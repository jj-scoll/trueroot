//! Task 7: the userspace catalogue (resolution, kernel s_dev, diff/apply,
//! argv matching reference). Everything runs in tempdirs; nothing touches
//! BPF or `/sys/fs/bpf`.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use trueroot::catalogue::gather::{Answer, Found, Part, RawPath, Round, What};
use trueroot::catalogue::{
    self, CatalogueFile, CatalogueKeys, CatalogueMaps, Refresher, ResolvedCatalogue, apply_diff,
    argv_token, diff, resolve,
};
use trueroot_common::fsid::{self, inode_key_for};
use trueroot_common::{
    ArgKey, CatalogueEntry, FlagKey, InodeKey, UNIT_MAX, WEB_UNITS_MAX, WebUnitKey, interp, tags,
};

fn write_exe(path: &Path, body: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn key_of(path: &Path) -> InodeKey {
    inode_key_for(path).unwrap()
}

/// A catalogue whose only search path is `<root>/bin`, with one AGENT
/// entry `agent`.
fn agent_catalogue(root: &Path, extra: &str) -> CatalogueFile {
    let text = format!(
        r#"
search_paths = ["{}/bin"]

[[entry]]
id = "agent"
tags = ["AGENT"]
exe = ["agent"]
{extra}
"#,
        root.display()
    );
    CatalogueFile::parse(&text).unwrap()
}

/// The shipped catalogue with no search paths, so resolution is
/// host-independent (only argv, flag, gate and basename rows remain).
fn shipped_offline() -> ResolvedCatalogue {
    let mut f = CatalogueFile::shipped();
    f.search_paths.clear();
    resolve(&f).unwrap()
}

fn a(v: &[&str]) -> Vec<Vec<u8>> {
    v.iter().map(|s| s.as_bytes().to_vec()).collect()
}

fn tok(class: u32, argv: &[&str]) -> Option<String> {
    let owned = a(argv);
    let refs: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
    argv_token(class, &refs).map(|t| String::from_utf8(t).unwrap())
}

#[test]
fn refresh_after_replace_adds_new_inode_then_removes_old() {
    let root = tempfile::tempdir().unwrap();
    let exe = root.path().join("bin/agent");
    write_exe(&exe, "#!/bin/sh\necho v1\n");
    let file = agent_catalogue(root.path(), "");

    let old = resolve(&file).unwrap();
    let old_key = key_of(&exe);
    assert_eq!(old.inode.keys().copied().collect::<Vec<_>>(), vec![old_key]);

    // Replace the way package managers and nix do: write aside, rename over.
    let tmp = root.path().join("bin/.agent.new");
    write_exe(&tmp, "#!/bin/sh\necho v2\n");
    fs::rename(&tmp, &exe).unwrap();
    let new = resolve(&file).unwrap();
    let new_key = key_of(&exe);
    assert_ne!(old_key, new_key);

    let d = diff(&old, &new);
    assert_eq!(
        d.add.inode.keys().copied().collect::<Vec<_>>(),
        vec![new_key]
    );
    assert_eq!(
        d.remove.inode.iter().copied().collect::<Vec<_>>(),
        vec![old_key]
    );
    assert!(d.add.argv.is_empty() && d.remove.argv.is_empty());
    assert!(d.add.flags.is_empty() && d.remove.flags.is_empty());
}

/// Task 12 review C1: the catalogue and the policy compiler compute the
/// same kernel key for one file (and for a symlink to it).
#[test]
fn catalogue_and_policy_keys_agree() {
    use trueroot_policy::{FsResolver, Hold, Resolver};
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("opt/agent-real");
    write_exe(&target, "#!/bin/sh\n");
    fs::create_dir_all(root.path().join("bin")).unwrap();
    symlink(&target, root.path().join("bin/agent")).unwrap();

    let cat = resolve(&agent_catalogue(root.path(), "")).unwrap();
    let cat_keys: Vec<InodeKey> = cat.inode.keys().copied().collect();
    let pol = FsResolver::new(vec![]).unwrap();
    let link = root.path().join("bin/agent");
    let obj: Vec<InodeKey> = pol
        .paths(&[link.to_str().unwrap().to_owned()], &[], &Hold::first(1))
        .objects
        .into_iter()
        .map(|f| f.key)
        .collect();
    assert_eq!(cat_keys.len(), 1);
    assert_eq!(obj, cat_keys);
    assert_eq!(pol.exe(target.to_str().unwrap()), cat_keys);
}

#[test]
fn symlink_resolves_to_target_inode() {
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("opt/agent-1.0/agent-real");
    write_exe(&target, "#!/bin/sh\n");
    fs::create_dir_all(root.path().join("bin")).unwrap();
    symlink(&target, root.path().join("bin/agent")).unwrap();

    let r = resolve(&agent_catalogue(root.path(), "")).unwrap();
    let key = key_of(&target);
    let (entry, path) = r.inode.get(&key).expect("target inode catalogued");
    assert_eq!(entry.self_tags, tags::AGENT);
    assert_eq!(path, &fs::canonicalize(&target).unwrap());
    assert_eq!(r.inode.len(), 1);
}

#[test]
fn renamed_copy_is_not_in_catalogue() {
    let root = tempfile::tempdir().unwrap();
    let exe = root.path().join("bin/agent");
    write_exe(&exe, "#!/bin/sh\n");
    let outside = root.path().join("elsewhere/other-name");
    fs::create_dir_all(outside.parent().unwrap()).unwrap();
    fs::copy(&exe, &outside).unwrap();
    // A renamed copy inside a search path is not matched either.
    let inside = root.path().join("bin/other-name");
    fs::copy(&exe, &inside).unwrap();

    let r = resolve(&agent_catalogue(root.path(), "")).unwrap();
    assert!(r.inode.contains_key(&key_of(&exe)));
    assert!(!r.inode.contains_key(&key_of(&outside)));
    assert!(!r.inode.contains_key(&key_of(&inside)));
}

#[test]
fn argv_token_cases() {
    assert_eq!(
        tok(interp::NODE, &["node", "/opt/a/cli.js"]).as_deref(),
        Some("/opt/a/cli.js")
    );
    assert_eq!(
        tok(interp::PYTHON, &["python3", "-m", "aider"]).as_deref(),
        Some("aider")
    );
    assert_eq!(
        tok(
            interp::NPX,
            &["npx", "-y", "@anthropic-ai/claude-code@1.2.3"]
        )
        .as_deref(),
        Some("@anthropic-ai/claude-code")
    );
    assert_eq!(
        tok(interp::PNPM, &["pnpm", "dlx", "pkg@2"]).as_deref(),
        Some("pkg")
    );
    assert_eq!(tok(interp::PNPM, &["pnpm", "install"]), None);
    assert_eq!(
        tok(interp::NODE, &["deno", "run", "-A", "/x.ts"]).as_deref(),
        Some("/x.ts")
    );
}

#[test]
fn argv_token_edges() {
    // Scoped package without a version is unchanged; unscoped is cut at '@'.
    assert_eq!(
        tok(interp::NPX, &["npx", "@scope/pkg"]).as_deref(),
        Some("@scope/pkg")
    );
    assert_eq!(tok(interp::NPX, &["npx", "pkg"]).as_deref(), Some("pkg"));
    // Only argv[1..=4] is scanned.
    assert_eq!(
        tok(interp::NODE, &["node", "-a", "-b", "-c", "-d", "/late.js"]),
        None
    );
    assert_eq!(
        tok(interp::NODE, &["node", "-a", "-b", "-c", "/edge.js"]).as_deref(),
        Some("/edge.js")
    );
    // `-m` whose module falls outside the window, or is missing.
    assert_eq!(tok(interp::PYTHON, &["python3", "-m"]), None);
    // No token at all, and an unknown class.
    assert_eq!(tok(interp::NODE, &["node"]), None);
    assert_eq!(tok(interp::NODE, &[]), None);
    assert_eq!(tok(interp::NONE, &["x", "/y"]), None);
    // pnpm dlx with flags before the package.
    assert_eq!(
        tok(interp::PNPM, &["pnpm", "dlx", "--silent", "@s/p@1"]).as_deref(),
        Some("@s/p")
    );
    // A token the kernel's 128-byte read cannot tell from a truncated one
    // never matches (see kernel_key_limits_leave_a_byte_to_detect_truncation).
    let long = format!("/{}", "a".repeat(126));
    assert_eq!(tok(interp::NODE, &["node", &long]), None);
    let fits = format!("/{}", "a".repeat(125));
    assert_eq!(
        tok(interp::NODE, &["node", &fits]).as_deref(),
        Some(fits.as_str())
    );
}

/// `bpf_probe_read_user_str(buf, size, p)` returns `size` both for a string
/// that exactly fills `buf` and for one it truncated, so a value only fits
/// if it leaves at least two bytes free: the NUL, and one so that a return
/// of `size` always means "did not fit". Limits: 126 (argv, basename),
/// 122 (gate token after the 4-byte id). Flags stop at `FLAG_MAX` (48).
#[test]
fn kernel_key_limits_leave_a_byte_to_detect_truncation() {
    let s = |n: usize| "a".repeat(n);
    assert!(catalogue::arg_key(interp::NODE, s(126)).is_some());
    assert!(catalogue::arg_key(interp::NODE, s(127)).is_none());
    assert!(catalogue::basename_key(s(126)).is_some());
    assert!(catalogue::basename_key(s(127)).is_none());
    assert!(catalogue::flag_key(1, s(48)).is_some());
    assert!(catalogue::flag_key(1, s(49)).is_none());
    assert!(catalogue::gate_key(1, s(122)).is_some());
    assert!(catalogue::gate_key(1, s(123)).is_none());

    let fits = format!("/{}", s(125));
    assert_eq!(
        tok(interp::NODE, &["node", &fits]).as_deref(),
        Some(fits.as_str())
    );
    assert_eq!(tok(interp::NODE, &["node", &format!("/{}", s(126))]), None);
}

/// The raw argv token is what the kernel reads, so its length is checked
/// before the npm `@version` is stripped.
#[test]
fn argv_token_checks_raw_length_before_stripping_version() {
    let raw = |n: usize| format!("@a/b@{}", "1".repeat(n - 5));
    assert_eq!(raw(126).len(), 126);
    assert_eq!(
        tok(interp::NPX, &["npx", &raw(126)]).as_deref(),
        Some("@a/b")
    );
    assert_eq!(tok(interp::NPX, &["npx", &raw(127)]), None);
    assert_eq!(tok(interp::NPX, &["npx", &raw(205)]), None);
    assert_eq!(tok(interp::PNPM, &["pnpm", "dlx", &raw(127)]), None);
}

#[test]
fn overlong_argv_value_is_unmatchable() {
    let root = tempfile::tempdir().unwrap();
    let long = "x".repeat(127);
    let ok = "y".repeat(126);
    let extra = format!(
        r#"argv = [{{ interp = "node", value = "{long}" }}, {{ interp = "node", value = "{ok}" }}]"#
    );
    let r = resolve(&agent_catalogue(root.path(), &extra)).unwrap();
    assert_eq!(r.argv.len(), 1, "only the 126-byte value is matchable");
    let (k, e) = r.argv.iter().next().unwrap();
    assert_eq!(k.interp_class, interp::NODE);
    assert_eq!(&k.value[..126], ok.as_bytes());
    assert_eq!(k.value[126..], [0, 0]);
    assert_eq!(e.self_tags, tags::AGENT);
    assert_eq!(r.unmatchable.len(), 1);
    assert!(r.unmatchable[0].contains("agent"), "{:?}", r.unmatchable);
}

#[test]
fn pkg_install_gate() {
    let r = shipped_offline();
    let child = |argv: &[&str]| -> u32 {
        let Some(entry) = r.entry(argv[0]) else {
            return 0;
        };
        let owned = a(argv);
        let refs: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
        r.child_tags(&entry, &refs)
    };
    assert_eq!(child(&["npm", "ci"]), tags::PKG_INSTALL);
    assert_eq!(child(&["npm", "install"]), tags::PKG_INSTALL);
    assert_eq!(child(&["npm", "--silent", "i", "x"]), tags::PKG_INSTALL);
    assert_eq!(child(&["pnpm", "add", "x"]), tags::PKG_INSTALL);
    assert_eq!(child(&["yarn", "add", "x"]), tags::PKG_INSTALL);
    assert_eq!(child(&["uv", "pip", "install", "x"]), tags::PKG_INSTALL);
    assert_eq!(child(&["uv", "sync"]), tags::PKG_INSTALL);
    assert_eq!(child(&["pip", "install", "x"]), tags::PKG_INSTALL);
    assert_eq!(child(&["gem", "install", "x"]), tags::PKG_INSTALL);

    assert_eq!(child(&["npm", "test"]), 0);
    assert_eq!(child(&["npm", "run", "build"]), 0);
    assert_eq!(child(&["cargo", "run"]), 0);
    assert_eq!(child(&["pip", "list"]), 0);
    assert_eq!(child(&["uv", "run", "x"]), 0);
    // The gate looks only at argv[1..=3].
    assert_eq!(child(&["npm", "-a", "-b", "-c", "install"]), 0);
}

#[test]
fn ungated_child_tags_always_apply() {
    let root = tempfile::tempdir().unwrap();
    let text = format!(
        r#"
search_paths = ["{}/bin"]
[[entry]]
id = "pm"
child_tags = ["PKG_INSTALL"]
exe = ["pm"]
[[entry]]
id = "gpm"
child_tags = ["PKG_INSTALL"]
child_tags_when = ["install"]
exe = ["gpm"]
"#,
        root.path().display()
    );
    let r = resolve(&CatalogueFile::parse(&text).unwrap()).unwrap();
    let refs: [&[u8]; 2] = [b"pm", b"test"];
    let pm = r.entry("pm").unwrap();
    assert_eq!(pm.child_tags, tags::PKG_INSTALL);
    assert_eq!(r.child_tags(&pm, &refs), tags::PKG_INSTALL);
    // A gated entry carries no child tags itself: they live in its gate rows.
    let gpm = r.entry("gpm").unwrap();
    assert_eq!(gpm.child_tags, 0);
    assert_eq!(r.child_tags(&gpm, &refs), 0);
    assert_eq!(r.child_tags(&gpm, &[b"gpm", b"install"]), tags::PKG_INSTALL);
}

#[test]
fn shipped_catalogue_seeds() {
    let f = CatalogueFile::shipped();
    assert!(
        f.search_paths
            .iter()
            .any(|p| p == "/run/current-system/sw/bin")
    );
    assert!(f.search_paths.iter().any(|p| p == "/home/*/.local/bin"));
    let r = shipped_offline();
    for id in ["claude", "codex", "gemini", "cursor-agent", "aider", "q"] {
        let e = r.entry(id).unwrap_or_else(|| panic!("{id} missing"));
        assert_eq!(e.self_tags, tags::AGENT, "{id}");
        for flag in [
            "--dangerously-skip-permissions",
            "--yolo",
            "--trust-all-tools",
            "--no-interactive",
        ] {
            assert!(
                r.flags.contains(&catalogue::flag_key(e.id, flag).unwrap()),
                "{id} {flag}"
            );
        }
    }
    for id in [
        "dpkg",
        "rpm",
        "pacman",
        "apk",
        "nix-daemon",
        "switch-to-configuration",
    ] {
        assert_eq!(r.entry(id).unwrap().self_tags, tags::PKG_MANAGER, "{id}");
    }
    let claude = r.entry("claude").unwrap();
    let npx = catalogue::arg_key(interp::NPX, b"@anthropic-ai/claude-code").unwrap();
    assert_eq!(r.argv.get(&npx).map(|e| e.id), Some(claude.id));
    let aider = catalogue::arg_key(interp::PYTHON, b"aider").unwrap();
    assert_eq!(
        r.argv.get(&aider).map(|e| e.id),
        Some(r.entry("aider").unwrap().id)
    );
    // cargo carries no child tags; build scripts are matched by basename.
    assert!(r.entry("cargo").is_none_or(|e| e.child_tags == 0));
    let bsb = catalogue::basename_key(b"build-script-build").unwrap();
    assert_eq!(
        r.argv.get(&bsb).map(|e| (e.self_tags, e.child_tags)),
        Some((tags::PKG_INSTALL, 0))
    );
    assert!(r.unmatchable.is_empty(), "{:?}", r.unmatchable);
}

/// Web-runtime slice 1: the shipped web servers are WEB_RUNTIME by exe
/// (not basename: a payload renamed `php-fpm` must not escape WEB_SPAWN),
/// and `/usr/sbin`, where most of them live, is searched.
#[test]
fn shipped_catalogue_has_the_web_runtimes() {
    let f = CatalogueFile::shipped();
    assert!(f.search_paths.iter().any(|p| p == "/usr/sbin"));
    let web: Vec<_> = f
        .entries
        .iter()
        .filter(|e| e.tags.contains(&catalogue::Tag::WebRuntime))
        .collect();
    let exes: Vec<&str> = web
        .iter()
        .flat_map(|e| e.exe.iter().map(String::as_str))
        .collect();
    for name in [
        "php-fpm",
        "php-fpm8.2",
        "php-fpm7.4",
        "php-cgi",
        "php-cgi8.2",
        "apache2",
        "httpd",
        "nginx",
        "lighttpd",
        "uwsgi",
        "unitd",
    ] {
        assert!(exes.contains(&name), "{name} missing");
    }
    for e in &web {
        assert!(e.basename.is_empty(), "{}: matched by basename", e.id);
        assert!(e.child_tags.is_empty(), "{}: has child_tags", e.id);
        assert_eq!(e.tags, [catalogue::Tag::WebRuntime], "{}", e.id);
    }
    let r = shipped_offline();
    for id in ["php-fpm", "apache2", "nginx"] {
        assert_eq!(r.entry(id).unwrap().self_tags, tags::WEB_RUNTIME, "{id}");
    }
}

/// Web-runtime slice 4: Tomcat's JVM is a runtime in Tomcat's units only
/// (Debian `tomcat9`/`tomcat10`/`tomcat11`, RHEL and Fedora `tomcat`), from
/// any JDK under `/usr/lib/jvm`. No `node` entry ships: node apps have no
/// standard unit name, so tagging one is the operator's line to add.
#[test]
fn shipped_catalogue_has_tomcat_by_unit() {
    let f = CatalogueFile::shipped();
    let t = f
        .entries
        .iter()
        .find(|e| e.id == "tomcat")
        .expect("tomcat entry");
    assert_eq!(t.tags, [catalogue::Tag::WebRuntime]);
    assert_eq!(t.exe, ["java"]);
    assert_eq!(t.scripts, ["/usr/lib/jvm/*/bin/java"]);
    assert_eq!(
        t.units,
        [
            "tomcat.service",
            "tomcat9.service",
            "tomcat10.service",
            "tomcat11.service"
        ]
    );
    for e in &f.entries {
        if e.exe.iter().any(|x| x == "node" || x == "java") {
            assert!(!e.units.is_empty(), "{}: java or node without units", e.id);
        }
    }
    // Later entries are appended: the ids up to it are unchanged.
    assert_eq!(f.entries.iter().position(|e| e.id == "tomcat"), Some(27));
}

#[test]
fn web_tags_are_accepted_only_where_they_mean_something() {
    let ok = "[[entry]]\nid = \"x\"\ntags = [\"WEB_RUNTIME\"]\nexe = [\"x\"]\n";
    assert!(CatalogueFile::parse(ok).is_ok());
    // A runtime's children are not runtimes: their execs must stay
    // WEB_SPAWN.
    let child = "[[entry]]\nid = \"x\"\nchild_tags = [\"WEB_RUNTIME\"]\nexe = [\"x\"]\n";
    assert!(CatalogueFile::parse(child).is_err());
    // WEB_SPAWN is derived by the kernel, never set by a catalogue.
    let spawn = "[[entry]]\nid = \"x\"\ntags = [\"WEB_SPAWN\"]\nexe = [\"x\"]\n";
    assert!(CatalogueFile::parse(spawn).is_err());
}

/// Web-runtime slice 4: an entry with `units` makes a runtime of one
/// executable in named systemd units (java under `tomcat10.service`). It
/// must be WEB_RUNTIME and nothing else, match by its executable only, and
/// name units the kernel can match.
#[test]
fn unit_entries_are_web_runtimes_by_executable_only() {
    let entry = |body: &str| format!("[[entry]]\nid = \"tomcat\"\n{body}\n");
    let ok = entry("tags = [\"WEB_RUNTIME\"]\nexe = [\"java\"]\nunits = [\"tomcat10.service\"]");
    assert!(CatalogueFile::parse(&ok).is_ok(), "{ok}");
    let ok = entry(
        "tags = [\"WEB_RUNTIME\"]\nscripts = [\"/opt/app/bin/node\"]\nunits = [\"app.service\"]",
    );
    assert!(CatalogueFile::parse(&ok).is_ok(), "{ok}");
    let long = "x".repeat(UNIT_MAX);
    let ok = entry(&format!(
        "tags = [\"WEB_RUNTIME\"]\nexe = [\"java\"]\nunits = [\"{long}\"]"
    ));
    assert!(CatalogueFile::parse(&ok).is_ok());
    for body in [
        // Only WEB_RUNTIME: a unit is no proof of an agent or an install.
        "tags = [\"AGENT\"]\nexe = [\"java\"]\nunits = [\"a.service\"]",
        "tags = [\"WEB_RUNTIME\", \"AGENT\"]\nexe = [\"java\"]\nunits = [\"a.service\"]",
        "exe = [\"java\"]\nunits = [\"a.service\"]",
        "tags = [\"WEB_RUNTIME\"]\nchild_tags = [\"PKG_INSTALL\"]\nexe = [\"java\"]\nunits = [\"a.service\"]",
        // By executable only: argv and names are the caller's to choose.
        "tags = [\"WEB_RUNTIME\"]\nexe = [\"java\"]\nbasename = [\"java\"]\nunits = [\"a.service\"]",
        "tags = [\"WEB_RUNTIME\"]\nexe = [\"java\"]\nargv = [{ interp = \"node\", value = \"x\" }]\nunits = [\"a.service\"]",
        "tags = [\"WEB_RUNTIME\"]\nexe = [\"java\"]\nunsafe_flags = [\"--x\"]\nunits = [\"a.service\"]",
        "tags = [\"WEB_RUNTIME\"]\nunits = [\"a.service\"]",
        // Names the kernel can never match.
        "tags = [\"WEB_RUNTIME\"]\nexe = [\"java\"]\nunits = [\"\"]",
        "tags = [\"WEB_RUNTIME\"]\nexe = [\"java\"]\nunits = [\"system.slice/a.service\"]",
        "tags = [\"WEB_RUNTIME\"]\nexe = [\"java\"]\nunits = [\"a\\u0000.service\"]",
        "tags = [\"WEB_RUNTIME\"]\nexe = [\"java\"]\nunits = [\"user.slice\"]",
    ] {
        let text = entry(body);
        assert!(CatalogueFile::parse(&text).is_err(), "{text}");
    }
    let text = entry(&format!(
        "tags = [\"WEB_RUNTIME\"]\nexe = [\"java\"]\nunits = [\"{long}x\"]"
    ));
    assert!(CatalogueFile::parse(&text).is_err());
}

/// A unit entry's executable gets `WEB_UNITS` rows, one per unit, and no
/// `CATALOGUE_INODE` row: a `java` outside the units stays untagged. An
/// interpreter row on the same file (node) is kept.
#[test]
fn unit_entry_resolves_to_web_unit_rows_only() {
    let Some(sys) = root_controlled_exe() else {
        eprintln!("skipping: no root-controlled executable on this host");
        return;
    };
    let entries = format!(
        r#"
search_paths = ["{}"]
[[entry]]
id = "tomcat"
tags = ["WEB_RUNTIME"]
scripts = ["{}"]
units = ["tomcat10.service", "tomcat9.service"]
[[entry]]
id = "app"
tags = ["WEB_RUNTIME"]
exe = [{:?}]
units = ["app.service"]
"#,
        sys.parent().unwrap().display(),
        sys.display(),
        sys.file_name().unwrap()
    );
    let interpreter = format!(
        "[[interpreter]]\nclass = \"node\"\nexe = [{:?}]\n",
        sys.file_name().unwrap()
    );
    let key = key_of(&sys);
    let want = |u: &str, id| {
        (
            WebUnitKey::new(key, u).unwrap(),
            entry(id, tags::WEB_RUNTIME),
        )
    };
    let mut expect = vec![
        want("tomcat10.service", 1),
        want("tomcat9.service", 1),
        want("app.service", 2),
    ];
    expect.sort_by_key(|(k, _)| *k);
    for (text, interps) in [(entries.clone(), 0), (entries + &interpreter, 1)] {
        let r = resolve(&CatalogueFile::parse(&text).unwrap()).unwrap();
        assert_eq!(r.inode.len(), interps, "{:?}", r.inode);
        for (e, _) in r.inode.values() {
            assert_eq!((e.interp_class, e.self_tags), (interp::NODE, 0));
        }
        let rows: Vec<_> = r.web_units.iter().map(|(k, e)| (*k, *e)).collect();
        assert_eq!(rows, expect);
        assert_eq!(r.entry("tomcat").unwrap().self_tags, tags::WEB_RUNTIME);
        assert!(r.rejected.is_empty(), "{:?}", r.rejected);
    }
}

/// What a runtime's unit starts is WEB_SPAWN unless it is a runtime itself,
/// so a user who could name the file (`~/.local/bin/java -> bash`, or a file
/// of their own) could hide a shell. Only a root-controlled file, found by a
/// root-controlled path, is a runtime in a unit.
#[test]
fn unit_entries_take_only_root_controlled_files() {
    let tmp = tempfile::tempdir().unwrap();
    let bin = |u: &str| tmp.path().join("home").join(u).join(".local/bin");
    write_exe(&bin("alice").join("java"), "x");
    let mut users = vec!["alice"];
    if let Some(sys) = root_controlled_exe() {
        fs::create_dir_all(bin("mallory")).unwrap();
        symlink(&sys, bin("mallory").join("java")).unwrap();
        users.push("mallory");
    }
    let r = resolve(&shipped_under(tmp.path())).unwrap();
    assert!(r.web_units.is_empty(), "{:?}", r.web_units);
    assert!(r.inode.is_empty(), "{:?}", r.inode);
    for u in users {
        let from = format!("tomcat: {}", bin(u).join("java").display());
        assert!(
            r.rejected
                .iter()
                .any(|m| m.starts_with(&from) && m.contains("root-controlled")),
            "{u}: {:?}",
            r.rejected
        );
    }
}

/// Rows past `WEB_UNITS_MAX` are left out and reported, never a failed
/// apply.
#[test]
fn web_unit_rows_past_the_cap_are_rejected() {
    let Some(sys) = root_controlled_exe() else {
        eprintln!("skipping: no root-controlled executable on this host");
        return;
    };
    let units: Vec<String> = (0..WEB_UNITS_MAX + 3)
        .map(|i| format!("\"u{i}.service\""))
        .collect();
    let text = format!(
        "[[entry]]\nid = \"tomcat\"\ntags = [\"WEB_RUNTIME\"]\nscripts = [\"{}\"]\nunits = [{}]\n",
        sys.display(),
        units.join(", ")
    );
    let r = resolve(&CatalogueFile::parse(&text).unwrap()).unwrap();
    assert_eq!(r.web_units.len(), WEB_UNITS_MAX);
    assert_eq!(
        r.rejected
            .iter()
            .filter(|m| m.contains("WEB_UNITS"))
            .count(),
        1,
        "{:?}",
        r.rejected
    );
}

/// The seed's reference for the kernel's unit rule: the cgroup v2 leaf
/// of `/proc/<pid>/cgroup`'s `0::` path, refused under `user.slice`, past
/// seven names, or when it is longer than the kernel key holds.
#[test]
fn cgroup_unit_follows_the_kernel_rule() {
    use catalogue::cgroup_unit;
    let some = |p: &str| cgroup_unit(p.as_bytes()).map(|u| String::from_utf8(u.to_vec()).unwrap());
    assert_eq!(
        some("/system.slice/tomcat10.service").as_deref(),
        Some("tomcat10.service")
    );
    assert_eq!(
        some("/tomcat10.service").as_deref(),
        Some("tomcat10.service")
    );
    assert_eq!(some("/"), None);
    assert_eq!(some(""), None);
    assert_eq!(
        some("/user.slice/user-1000.slice/user@1000.service/app.slice/tomcat10.service"),
        None
    );
    assert_eq!(some("/system.slice/user.slice/x.service"), None);
    assert_eq!(some("/a/b/c/d/e/f/x.service").as_deref(), Some("x.service"));
    assert_eq!(some("/a/b/c/d/e/f/g/x.service"), None);
    let max = "x".repeat(UNIT_MAX);
    assert_eq!(some(&format!("/system.slice/{max}")), Some(max.clone()));
    assert_eq!(some(&format!("/system.slice/{max}x")), None);
}

#[test]
fn unknown_fields_are_rejected() {
    let bad = "[[entry]]\nid = \"x\"\nexe = [\"x\"]\nbogus = 1\n";
    assert!(CatalogueFile::parse(bad).is_err());
    assert!(CatalogueFile::parse("nonsense = 1\n").is_err());
    // Duplicate ids and kernel-computed tags are rejected too.
    let dup = "[[entry]]\nid = \"x\"\n[[entry]]\nid = \"x\"\n";
    assert!(CatalogueFile::parse(dup).is_err());
    let computed = "[[entry]]\nid = \"x\"\ntags = [\"ORPHAN_OF\"]\n";
    assert!(CatalogueFile::parse(computed).is_err());
}

#[test]
fn interpreter_class_merges_with_entry_on_same_inode() {
    let root = tempfile::tempdir().unwrap();
    let exe = root.path().join("bin/pnpm");
    write_exe(&exe, "#!/bin/sh\n");
    write_exe(&root.path().join("bin/node"), "#!/bin/sh\n");
    let text = format!(
        r#"
search_paths = ["{}/bin"]
[[interpreter]]
class = "pnpm"
exe = ["pnpm"]
[[interpreter]]
class = "node"
exe = ["node"]
[[entry]]
id = "pnpm"
child_tags = ["PKG_INSTALL"]
child_tags_when = ["install"]
exe = ["pnpm"]
"#,
        root.path().display()
    );
    let r = resolve(&CatalogueFile::parse(&text).unwrap()).unwrap();
    let (e, _) = r.inode.get(&key_of(&exe)).unwrap();
    assert_eq!(e.id, r.entry("pnpm").unwrap().id);
    assert_eq!(e.interp_class, interp::PNPM);
    let (n, _) = r.inode.get(&key_of(&root.path().join("bin/node"))).unwrap();
    assert_eq!((n.id, n.self_tags, n.interp_class), (0, 0, interp::NODE));
}

#[test]
fn glob_search_path_skips_unreadable_dirs() {
    let root = tempfile::tempdir().unwrap();
    let good = root.path().join("home/alice/bin/agent");
    write_exe(&good, "#!/bin/sh\n");
    write_exe(&root.path().join("home/bob/bin/agent"), "#!/bin/sh\n");
    let locked = root.path().join("home/bob");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let text = format!(
        r#"
search_paths = ["{}/home/*/bin", "{}/does-not-exist/*/bin"]
[[entry]]
id = "agent"
tags = ["AGENT"]
exe = ["agent"]
"#,
        root.path().display(),
        root.path().display()
    );
    let r = resolve(&CatalogueFile::parse(&text).unwrap()).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    let keys: Vec<_> = r.inode.keys().copied().collect();
    if is_root() {
        // Root reads mode-000 directories; only the missing glob is skipped.
        assert_eq!(keys.len(), 2);
        assert!(keys.contains(&key_of(&good)));
    } else {
        assert_eq!(keys, vec![key_of(&good)]);
    }
}

fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

/// A root-controlled, non-multicall executable on a filesystem with unique
/// inode keys: a file the catalogue may grant PKG_MANAGER. Tests cannot
/// create one without root, so they borrow the host's; `None` skips.
fn root_controlled_exe() -> Option<PathBuf> {
    let candidates = [
        "/run/current-system/sw/bin/bash",
        "/usr/bin/bash",
        "/bin/bash",
        "/usr/bin/env",
    ];
    candidates.iter().map(Path::new).find_map(|p| {
        let c = fs::canonicalize(p).ok()?;
        let unique = fsid::fs_magic(&c).is_ok_and(fsid::inode_key_is_unique);
        (c.file_name() == p.file_name()
            && unique
            && catalogue::trusted_path(p)
            && catalogue::trusted_path(&c))
        .then(|| p.to_path_buf())
    })
}

/// Review I1: a user's symlink in a user-writable search path, resolved
/// first because its entry comes first in the file, must not displace (or
/// merge an interpreter class into) a row a root-controlled lookup made.
#[test]
fn user_symlink_cannot_displace_a_root_controlled_row() {
    let Some(sys) = root_controlled_exe() else {
        eprintln!("skipping: no root-controlled executable on this host");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let bin = root.path().join("home/mallory/.local/bin");
    fs::create_dir_all(&bin).unwrap();
    symlink(&sys, bin.join("claude")).unwrap();
    symlink(&sys, bin.join("node")).unwrap();
    let text = format!(
        r#"
search_paths = ["{}"]
[[interpreter]]
class = "node"
exe = ["node"]
[[entry]]
id = "claude"
tags = ["AGENT"]
exe = ["claude"]
[[entry]]
id = "pm"
tags = ["PKG_MANAGER"]
scripts = ["{}"]
"#,
        bin.display(),
        sys.display()
    );
    let r = resolve(&CatalogueFile::parse(&text).unwrap()).unwrap();
    let (e, _) = r.inode.get(&key_of(&sys)).expect("pm row present");
    assert_eq!(
        (e.id, e.self_tags, e.interp_class),
        (r.entry("pm").unwrap().id, tags::PKG_MANAGER, interp::NONE),
        "rejected: {:?}",
        r.rejected
    );
    assert_eq!(r.inode.len(), 1);
    for who in ["claude", "interpreter"] {
        assert!(
            r.rejected
                .iter()
                .any(|m| m.starts_with(who) && m.contains("root-controlled")),
            "{who}: {:?}",
            r.rejected
        );
    }
}

#[test]
fn trust_granting_tag_requires_root_owned_path() {
    // A PKG_MANAGER binary planted in a user-owned search path must not be
    // catalogued: PKG_MANAGER relaxes policy, AGENT only restricts.
    let root = tempfile::tempdir().unwrap();
    write_exe(&root.path().join("bin/dpkg"), "#!/bin/sh\n");
    // World-writable and not sticky, so it is untrusted even when the test
    // runs as root (and the tempdir is root-owned).
    let bin = root.path().join("bin");
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o777)).unwrap();
    let text = format!(
        r#"
search_paths = ["{}/bin"]
[[entry]]
id = "dpkg"
tags = ["PKG_MANAGER"]
exe = ["dpkg"]
"#,
        root.path().display()
    );
    let r = resolve(&CatalogueFile::parse(&text).unwrap()).unwrap();
    assert!(r.inode.is_empty());
    assert_eq!(r.rejected.len(), 1, "{:?}", r.rejected);
    assert!(catalogue::trusted_path(Path::new("/")));
    assert!(!catalogue::trusted_path(&bin));
    if !is_root() {
        assert!(!catalogue::trusted_path(root.path()), "user-owned");
    }
}

/// `nix-daemon` is a symlink to the multicall `nix` binary, so cataloguing
/// its inode as PKG_MANAGER would grant it to every `nix build`. Runs only
/// where such a root-controlled multicall link exists (NixOS).
#[test]
fn trust_granting_tag_rejects_multicall_binaries() {
    let link = Path::new("/run/current-system/sw/bin/nix-daemon");
    let Ok(target) = fs::canonicalize(link) else {
        eprintln!("skipping: no {}", link.display());
        return;
    };
    if target.file_name() == link.file_name() || !catalogue::trusted_path(link) {
        eprintln!(
            "skipping: {} is not a root-controlled multicall link",
            link.display()
        );
        return;
    }
    let text = r#"
search_paths = ["/run/current-system/sw/bin"]
[[entry]]
id = "nix-daemon"
tags = ["PKG_MANAGER"]
exe = ["nix-daemon"]
"#;
    let r = resolve(&CatalogueFile::parse(text).unwrap()).unwrap();
    assert!(r.inode.is_empty(), "{:?}", r.inode);
    assert!(
        r.rejected.iter().any(|m| m.contains("multicall")),
        "{:?}",
        r.rejected
    );
}

/// Records every map operation in order.
#[derive(Default)]
struct FakeMaps {
    ops: RefCell<Vec<String>>,
    keys: CatalogueKeys,
    /// Rows of `keys.inode` that are not empty.
    rows: BTreeMap<InodeKey, CatalogueEntry>,
    fail_puts: usize,
}

impl FakeMaps {
    fn put(&mut self, what: String) -> io::Result<()> {
        if self.fail_puts > 0 {
            self.fail_puts -= 1;
            return Err(io::Error::other("injected"));
        }
        self.ops.borrow_mut().push(what);
        Ok(())
    }
}

impl CatalogueMaps for FakeMaps {
    fn put_inode(&mut self, k: &InodeKey, v: &CatalogueEntry) -> io::Result<()> {
        self.put(format!("put inode {}", k.ino))?;
        self.keys.inode.insert(*k);
        self.rows.insert(*k, *v);
        Ok(())
    }
    fn inode(&self, k: &InodeKey) -> io::Result<Option<CatalogueEntry>> {
        let row = self.rows.get(k).copied().unwrap_or(entry(0, 0));
        Ok(self.keys.inode.contains(k).then_some(row))
    }
    fn put_argv(&mut self, k: &ArgKey, _: &CatalogueEntry) -> io::Result<()> {
        self.put(format!("put argv {}", k.interp_class))?;
        self.keys.argv.insert(*k);
        Ok(())
    }
    fn put_flag(&mut self, k: &FlagKey) -> io::Result<()> {
        self.put(format!("put flag {}", k.catalogue_id))?;
        self.keys.flags.insert(*k);
        Ok(())
    }
    fn remove_inode(&mut self, k: &InodeKey) -> io::Result<()> {
        self.ops.borrow_mut().push(format!("del inode {}", k.ino));
        self.keys.inode.remove(k);
        Ok(())
    }
    fn remove_argv(&mut self, k: &ArgKey) -> io::Result<()> {
        self.ops
            .borrow_mut()
            .push(format!("del argv {}", k.interp_class));
        self.keys.argv.remove(k);
        Ok(())
    }
    fn remove_flag(&mut self, k: &FlagKey) -> io::Result<()> {
        self.ops
            .borrow_mut()
            .push(format!("del flag {}", k.catalogue_id));
        self.keys.flags.remove(k);
        Ok(())
    }
    fn put_web_unit(&mut self, k: &WebUnitKey, _: &CatalogueEntry) -> io::Result<()> {
        self.put(format!("put unit {}", k.exe.ino))?;
        self.keys.web_units.insert(*k);
        Ok(())
    }
    fn remove_web_unit(&mut self, k: &WebUnitKey) -> io::Result<()> {
        self.ops
            .borrow_mut()
            .push(format!("del unit {}", k.exe.ino));
        self.keys.web_units.remove(k);
        Ok(())
    }
    fn keys(&self) -> io::Result<CatalogueKeys> {
        Ok(self.keys.clone())
    }
}

fn entry(id: u32, self_tags: u32) -> CatalogueEntry {
    CatalogueEntry {
        id,
        self_tags,
        child_tags: 0,
        interp_class: 0,
    }
}

fn ikey(ino: u64) -> InodeKey {
    InodeKey { dev: 1, ino }
}

/// Web-runtime slice 4: `WEB_UNITS` rows ride the same diff: new and
/// changed rows first, stale ones after, and a resync removes rows a
/// previous daemon left.
#[test]
fn web_unit_rows_are_diffed_and_applied_with_the_rest() {
    let u = |ino, name| WebUnitKey::new(ikey(ino), name).unwrap();
    let mut old = ResolvedCatalogue::default();
    let mut new = ResolvedCatalogue::default();
    old.web_units
        .insert(u(1, "a.service"), entry(1, tags::WEB_RUNTIME));
    old.web_units
        .insert(u(2, "b.service"), entry(1, tags::WEB_RUNTIME));
    new.web_units
        .insert(u(2, "b.service"), entry(2, tags::WEB_RUNTIME));
    new.web_units
        .insert(u(3, "a.service"), entry(1, tags::WEB_RUNTIME));
    let d = diff(&old, &new);
    assert_eq!(
        d.add.web_units.keys().copied().collect::<Vec<_>>(),
        [u(2, "b.service"), u(3, "a.service")]
    );
    assert_eq!(
        d.remove.web_units.iter().copied().collect::<Vec<_>>(),
        [u(1, "a.service")]
    );
    let mut m = FakeMaps::default();
    apply_diff(&mut m, &d).unwrap();
    assert_eq!(*m.ops.borrow(), ["put unit 2", "put unit 3", "del unit 1"]);
    // A resync against keys read back removes what `new` lacks.
    let mut m = FakeMaps::default();
    m.keys.web_units.insert(u(9, "gone.service"));
    let mut r = Refresher::new();
    r.refresh_with(Ok(new.clone()), &mut m, Instant::now())
        .unwrap();
    assert!(
        m.ops.borrow().contains(&"del unit 9".to_string()),
        "{:?}",
        m.ops
    );
    assert_eq!(
        m.keys.web_units.iter().copied().collect::<Vec<_>>(),
        [u(2, "b.service"), u(3, "a.service")]
    );
}

#[test]
fn apply_diff_adds_everything_before_removing_anything() {
    let mut old = ResolvedCatalogue::default();
    let mut new = ResolvedCatalogue::default();
    old.inode
        .insert(ikey(1), (entry(1, tags::AGENT), "/a".into()));
    old.inode
        .insert(ikey(2), (entry(2, tags::AGENT), "/b".into()));
    old.argv.insert(
        catalogue::arg_key(interp::NODE, b"/old.js").unwrap(),
        entry(1, tags::AGENT),
    );
    old.flags.insert(catalogue::flag_key(1, "--old").unwrap());
    // ikey(2) stays with a changed entry: an update, never a remove.
    new.inode
        .insert(ikey(2), (entry(2, tags::PKG_MANAGER), "/b".into()));
    new.inode
        .insert(ikey(3), (entry(1, tags::AGENT), "/c".into()));
    new.argv.insert(
        catalogue::arg_key(interp::NPX, b"new").unwrap(),
        entry(1, tags::AGENT),
    );
    new.flags.insert(catalogue::flag_key(2, "--new").unwrap());

    let d = diff(&old, &new);
    assert_eq!(
        d.add.inode.keys().map(|k| k.ino).collect::<Vec<_>>(),
        vec![2, 3]
    );
    assert_eq!(
        d.remove.inode.iter().map(|k| k.ino).collect::<Vec<_>>(),
        vec![1]
    );

    let mut maps = FakeMaps::default();
    apply_diff(&mut maps, &d).unwrap();
    let ops = maps.ops.borrow().clone();
    // 2 inode + 1 argv + 1 flag puts, then 1 of each removed.
    assert_eq!(ops.len(), 7, "{ops:?}");
    let first_del = ops.iter().position(|o| o.starts_with("del")).unwrap();
    assert!(
        ops[..first_del].iter().all(|o| o.starts_with("put")),
        "{ops:?}"
    );
    assert!(
        ops[first_del..].iter().all(|o| o.starts_with("del")),
        "{ops:?}"
    );
    assert!(!ops.contains(&"del inode 2".to_string()), "{ops:?}");
}

#[test]
fn failed_apply_is_not_committed_and_next_refresh_resyncs() {
    let root = tempfile::tempdir().unwrap();
    let exe = root.path().join("bin/agent");
    write_exe(&exe, "#!/bin/sh\n");
    let file = agent_catalogue(root.path(), r#"unsafe_flags = ["--yolo"]"#);

    // A previous daemon left a stale key in the pinned map.
    let mut maps = FakeMaps::default();
    maps.keys.inode.insert(ikey(424242));
    let mut r = Refresher::new();
    let t0 = Instant::now();
    assert!(r.due(t0), "a fresh refresher is due at start");

    maps.fail_puts = 1;
    assert!(r.refresh(&file, &mut maps, t0).is_err());
    assert!(r.current().inode.is_empty(), "failed apply must not commit");
    assert!(r.due(t0), "a failed apply stays due");

    r.refresh(&file, &mut maps, t0).unwrap();
    assert_eq!(
        maps.keys.inode.iter().copied().collect::<Vec<_>>(),
        vec![key_of(&exe)],
        "stale key removed, new key present"
    );
    assert_eq!(maps.keys.flags.len(), 1);
    assert!(!r.due(t0 + Duration::from_secs(29)));
    assert!(r.due(t0 + catalogue::REFRESH_INTERVAL));

    // A steady-state refresh with nothing changed writes nothing.
    maps.ops.borrow_mut().clear();
    r.refresh(&file, &mut maps, t0 + catalogue::REFRESH_INTERVAL)
        .unwrap();
    assert!(maps.ops.borrow().is_empty(), "{:?}", maps.ops.borrow());
}

/// Carried over from the Task 12 review (I1): a lookup through a `home/*`
/// search path that resolves outside that user's home, and not to a
/// root-controlled file, is dropped with a warning, so one user cannot tag
/// another user's files. A symlink that stays inside the home is kept.
#[test]
fn home_search_path_symlink_leaving_the_home_is_dropped() {
    let root = tempfile::tempdir().unwrap();
    let home = |u: &str| root.path().join("home").join(u);
    let real = home("alice").join(".local/share/agent/agent-real");
    write_exe(&real, "#!/bin/sh\n");
    fs::create_dir_all(home("alice").join(".local/bin")).unwrap();
    symlink(&real, home("alice").join(".local/bin/agent")).unwrap();
    // World-writable, so never root-controlled even when tests run as root.
    let other = home("bob").join("tools/thing");
    write_exe(&other, "#!/bin/sh\n");
    fs::set_permissions(home("bob").join("tools"), fs::Permissions::from_mode(0o777)).unwrap();
    fs::create_dir_all(home("mallory").join(".local/bin")).unwrap();
    symlink(&other, home("mallory").join(".local/bin/agent")).unwrap();
    let text = format!(
        r#"
search_paths = ["{}/home/*/.local/bin"]
[[entry]]
id = "agent"
tags = ["AGENT"]
exe = ["agent"]
"#,
        root.path().display()
    );
    let r = resolve(&CatalogueFile::parse(&text).unwrap()).unwrap();
    assert_eq!(
        r.inode.keys().copied().collect::<Vec<_>>(),
        vec![key_of(&real)],
        "{:?}",
        r.rejected
    );
    assert_eq!(r.rejected.len(), 1, "{:?}", r.rejected);
    assert!(
        r.rejected[0].contains("mallory") && r.rejected[0].contains("outside"),
        "{:?}",
        r.rejected
    );
}

/// Review M3: when the mount table cannot be read, resolution fails and the
/// refresher keeps what the kernel holds instead of applying an empty
/// catalogue (which would remove every row).
#[test]
fn failed_resolve_keeps_the_applied_catalogue() {
    let root = tempfile::tempdir().unwrap();
    let exe = root.path().join("bin/agent");
    write_exe(&exe, "#!/bin/sh\n");
    let file = agent_catalogue(root.path(), r#"unsafe_flags = ["--yolo"]"#);
    let mut maps = FakeMaps::default();
    let mut r = Refresher::new();
    let t0 = Instant::now();
    r.refresh(&file, &mut maps, t0).unwrap();
    let before = maps.keys.clone();
    assert_eq!(before.inode.len(), 1);
    maps.ops.borrow_mut().clear();

    let t1 = t0 + catalogue::REFRESH_INTERVAL;
    let err = io::Error::other("mountinfo unreadable");
    assert!(r.refresh_with(Err(err), &mut maps, t1).is_err());
    assert!(maps.ops.borrow().is_empty(), "{:?}", maps.ops.borrow());
    assert_eq!(maps.keys, before);
    assert_eq!(r.current().inode.len(), 1, "current catalogue kept");
    assert!(r.due(t1), "a failed resolve is retried on the next tick");
}

#[test]
fn limitations_doc_states_rename_evasion() {
    let doc = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/limitations.md"
    ))
    .unwrap();
    assert!(doc.contains("A renamed copy of an agent binary is not tagged AGENT"));
}

/// `r.flags` holds `flag` for the shipped entry `id`.
fn shipped_flag(r: &ResolvedCatalogue, id: &str, flag: &str) -> bool {
    let e = r.entry(id).unwrap_or_else(|| panic!("{id} missing"));
    r.flags.contains(&catalogue::flag_key(e.id, flag).unwrap())
}

/// K2 follow-up (docs/spikes/k2.md): most public `--trust-all-tools`
/// launches are `kiro-cli` or `kiro-cli-chat`.
#[test]
fn shipped_kiro_is_an_agent_with_trust_all_tools() {
    let f = CatalogueFile::shipped();
    let spec = f
        .entries
        .iter()
        .find(|e| e.id == "kiro")
        .expect("kiro entry");
    assert_eq!(spec.exe, ["kiro-cli", "kiro-cli-chat"]);
    let r = shipped_offline();
    assert_eq!(r.entry("kiro").unwrap().self_tags, tags::AGENT);
    assert!(shipped_flag(&r, "kiro", "--trust-all-tools"));
}

/// K2 follow-up: cursor-agent's `--force` runs commands without asking.
#[test]
fn shipped_cursor_agent_flags_force() {
    let r = shipped_offline();
    assert!(shipped_flag(&r, "cursor-agent", "--force"));
}

/// K2 follow-up: codex's own spelling of "no approvals, no sandbox"
/// (41 bytes, matchable since `FLAG_MAX` is 48).
#[test]
fn shipped_codex_flags_bypass_approvals_and_sandbox() {
    let r = shipped_offline();
    assert!(shipped_flag(
        &r,
        "codex",
        "--dangerously-bypass-approvals-and-sandbox"
    ));
}

// ---------------------------------------------------------------------------
// Root's home, version managers, and the entries added with them

/// The shipped catalogue with every search path and script moved under
/// `root`, so its real patterns resolve against a fixture tree.
fn shipped_under(root: &Path) -> CatalogueFile {
    let mut f = CatalogueFile::shipped();
    let entries = f.entries.iter_mut().flat_map(|e| e.scripts.iter_mut());
    for p in f.search_paths.iter_mut().chain(entries) {
        *p = format!("{}{p}", root.display());
    }
    f
}

/// The entry ids and tags `r` gives `path`, or `None` when it has no row.
fn row<'a>(r: &'a ResolvedCatalogue, path: &Path) -> Option<(&'a str, u32)> {
    let (e, _) = r.inode.get(&key_of(path))?;
    Some((r.name(e.id).unwrap_or("interpreter"), e.self_tags))
}

/// The list exists twice, in Rust (a catalogue file without
/// `search_paths`) and in the shipped TOML.
#[test]
fn default_search_paths_equal_the_shipped_ones() {
    let omitted = CatalogueFile::parse("").unwrap();
    assert_eq!(omitted.search_paths, CatalogueFile::shipped().search_paths);
}

/// Where a user's own installs live, under a home directory.
const HOME_BINS: &[&str] = &[
    ".local/bin",
    ".npm-global/bin",
    ".nix-profile/bin",
    ".bun/bin",
    ".opencode/bin",
    ".nvm/versions/node/v24.1.0/bin",
    ".local/share/fnm/node-versions/v24.1.0/installation/bin",
    ".fnm/node-versions/v24.1.0/installation/bin",
    ".volta/tools/image/node/24.1.0/bin",
    ".volta/tools/image/packages/some-agent/bin",
    ".volta/tools/image/packages/@anthropic-ai/claude-code/bin",
    ".local/share/pnpm",
    ".local/share/pnpm/bin",
    ".local/share/mise/installs/node/24.1.0/bin",
    ".asdf/installs/nodejs/24.1.0/bin",
];

/// AI-1: an agent root installed used to run untagged. Every per-user
/// location is searched for root as well as for the users under /home.
#[test]
fn shipped_paths_find_an_agent_in_root_and_user_homes() {
    for home in ["root", "home/alice"] {
        for bin in HOME_BINS {
            let tmp = tempfile::tempdir().unwrap();
            let exe = tmp.path().join(home).join(bin).join("claude");
            write_exe(&exe, "#!/bin/sh\n");
            let r = resolve(&shipped_under(tmp.path())).unwrap();
            assert_eq!(
                row(&r, &exe),
                Some(("claude", tags::AGENT)),
                "/{home}/{bin}: {:?}",
                r.rejected
            );
        }
    }
}

/// Shim directories hold links to one shared binary (volta-shim, mise), so
/// a row there would tag every tool the version manager starts.
#[test]
fn shim_directories_are_not_searched() {
    let tmp = tempfile::tempdir().unwrap();
    for home in ["root", "home/alice"] {
        for shims in [".volta/bin", ".local/share/mise/shims", ".asdf/shims"] {
            write_exe(&tmp.path().join(home).join(shims).join("claude"), "x");
        }
    }
    let r = resolve(&shipped_under(tmp.path())).unwrap();
    assert!(r.inode.is_empty(), "{:?}", r.inode);
}

/// PKG_MANAGER in a version-manager directory is refused like in any other
/// user-writable path.
#[test]
fn version_manager_paths_never_grant_pkg_manager() {
    for bin in HOME_BINS {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("home/alice").join(bin);
        write_exe(&dir.join("dpkg"), "#!/bin/sh\n");
        // Untrusted even when the tests run as root.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
        let r = resolve(&shipped_under(tmp.path())).unwrap();
        assert!(r.inode.is_empty(), "{bin}: {:?}", r.inode);
        assert!(
            r.rejected.iter().any(|m| m.starts_with("dpkg")),
            "{bin}: {:?}",
            r.rejected
        );
    }
}

/// Files in root's home pass `trusted_path`, but no system package manager
/// lives there, and an `npm install -g` run by root can create one named
/// `dpkg`. PKG_MANAGER is refused by location. The VM scenario
/// `root_home_agent_tagged` covers the refusal in `resolve`.
#[test]
fn root_home_is_not_a_package_manager_location() {
    for p in ["/root", "/root/.local/bin/dpkg", "/root/.nvm/x/bin/rpm"] {
        assert!(catalogue::in_root_home(Path::new(p)), "{p}");
    }
    for p in ["/", "/usr/bin/dpkg", "/rootfs/usr/bin/dpkg", "/home/root/x"] {
        assert!(!catalogue::in_root_home(Path::new(p)), "{p}");
    }
}

/// The `*` for the version comes after the `*` for the user, and the lookup
/// stays bound to that user's home: a version directory cannot be used to
/// tag another user's file.
#[test]
fn version_directory_symlink_leaving_the_home_is_dropped() {
    let tmp = tempfile::tempdir().unwrap();
    let home = |u: &str| tmp.path().join("home").join(u);
    let other = home("bob").join("tools/thing");
    write_exe(&other, "#!/bin/sh\n");
    fs::set_permissions(home("bob").join("tools"), fs::Permissions::from_mode(0o777)).unwrap();
    let node = home("mallory").join(".nvm/versions/node");
    // The file itself, and a whole version directory, linked to bob's.
    fs::create_dir_all(node.join("v1/bin")).unwrap();
    symlink(&other, node.join("v1/bin/claude")).unwrap();
    write_exe(&home("bob").join("tools/bin/claude"), "#!/bin/sh\n");
    symlink(home("bob").join("tools"), node.join("v2")).unwrap();
    let r = resolve(&shipped_under(tmp.path())).unwrap();
    assert!(r.inode.is_empty(), "{:?}", r.inode);
    assert_eq!(
        r.rejected.iter().filter(|m| m.contains("outside")).count(),
        2,
        "{:?}",
        r.rejected
    );
}

/// A user's version directory cannot displace a root-controlled row either.
#[test]
fn version_directory_symlink_cannot_displace_a_root_controlled_row() {
    let Some(sys) = root_controlled_exe() else {
        eprintln!("skipping: no root-controlled executable on this host");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("home/mallory/.nvm/versions/node/v1/bin");
    fs::create_dir_all(&bin).unwrap();
    symlink(&sys, bin.join("claude")).unwrap();
    symlink(&sys, bin.join("node")).unwrap();
    let mut f = shipped_under(tmp.path());
    let dpkg = f.entries.iter_mut().find(|e| e.id == "dpkg").unwrap();
    dpkg.scripts.push(sys.display().to_string());
    let r = resolve(&f).unwrap();
    assert_eq!(row(&r, &sys), Some(("dpkg", tags::PKG_MANAGER)));
    assert_eq!(r.inode[&key_of(&sys)].0.interp_class, interp::NONE);
}

/// A user can create any number of version directories. Each `*` in a home
/// gives at most `GLOB_MAX` directories, and the cut is reported.
#[test]
fn version_directories_past_the_cap_are_reported() {
    let tmp = tempfile::tempdir().unwrap();
    let node = tmp.path().join("home/alice/.nvm/versions/node");
    for i in 0..catalogue::GLOB_MAX + 5 {
        write_exe(&node.join(format!("v{i:04}/bin/claude")), "#!/bin/sh\n");
    }
    let r = resolve(&shipped_under(tmp.path())).unwrap();
    assert_eq!(r.inode.len(), catalogue::GLOB_MAX);
    assert!(
        r.rejected
            .iter()
            .any(|m| m.contains("node/*/bin: more than 128 directories")),
        "{:?}",
        r.rejected
    );
}

/// The number of users under /home is not capped: every home is searched.
#[test]
fn every_home_is_searched() {
    let tmp = tempfile::tempdir().unwrap();
    let homes = catalogue::GLOB_MAX + 5;
    for i in 0..homes {
        let exe = format!("home/u{i:04}/.local/bin/claude");
        write_exe(&tmp.path().join(exe), "#!/bin/sh\n");
    }
    let r = resolve(&shipped_under(tmp.path())).unwrap();
    assert_eq!(r.inode.len(), homes, "{:?}", r.rejected);
}

/// One home gets at most `HOME_ROWS_MAX` rows, so a user cannot use up the
/// kernel map and leave another user's agents untagged. All rows together
/// stay at half the map, because a refresh adds the new rows before it
/// removes the old ones.
#[test]
fn inode_rows_are_capped_per_home_and_in_total() {
    let tmp = tempfile::tempdir().unwrap();
    let names: Vec<String> = (0..catalogue::HOME_ROWS_MAX + 3)
        .map(|i| format!("a{i:04}"))
        .collect();
    let text = format!(
        "search_paths = [\"{}/home/*/.local/bin\"]\n[[entry]]\nid = \"agent\"\ntags = [\"AGENT\"]\nexe = {names:?}\n",
        tmp.path().display()
    );
    let f = CatalogueFile::parse(&text).unwrap();
    let bin = |u: &str| tmp.path().join("home").join(u).join(".local/bin");
    for n in &names {
        write_exe(&bin("aaa").join(n), "x");
    }
    let last = bin("zoe").join(names.last().unwrap());
    write_exe(&last, "x");
    let r = resolve(&f).unwrap();
    assert_eq!(r.inode.len(), catalogue::HOME_ROWS_MAX + 1);
    assert_eq!(row(&r, &last), Some(("agent", tags::AGENT)));
    assert_eq!(r.rejected.len(), 1, "{:?}", r.rejected);
    assert!(r.rejected[0].contains("aaa"), "{:?}", r.rejected);

    for u in 0..catalogue::INODE_ROWS_MAX / catalogue::HOME_ROWS_MAX {
        for n in &names {
            write_exe(&bin(&format!("m{u}")).join(n), "x");
        }
    }
    let r = resolve(&f).unwrap();
    assert_eq!(r.inode.len(), catalogue::INODE_ROWS_MAX);
    assert!(
        r.rejected.iter().any(|m| m.contains("CATALOGUE_INODE")),
        "{:?}",
        r.rejected
    );
}

/// Each refresh compares every rejection with the previous ones and logs
/// the new ones, so one home gets at most `HOME_REJECTS_MAX` of them. It
/// cannot hide another home's.
#[test]
fn rejections_are_capped_per_home() {
    let tmp = tempfile::tempdir().unwrap();
    let home = |u: &str| tmp.path().join("home").join(u);
    let other = home("bob").join("tools/thing");
    write_exe(&other, "x");
    fs::set_permissions(home("bob").join("tools"), fs::Permissions::from_mode(0o777)).unwrap();
    for (user, versions) in [("aaa", catalogue::GLOB_MAX), ("zoe", 1)] {
        for v in 0..versions {
            let bin = home(user).join(format!(".nvm/versions/node/v{v}/bin"));
            fs::create_dir_all(&bin).unwrap();
            for name in ["claude", "codex", "node"] {
                symlink(&other, bin.join(name)).unwrap();
            }
        }
    }
    let r = resolve(&shipped_under(tmp.path())).unwrap();
    let of = |u: &str| r.rejected.iter().filter(|m| m.contains(u)).count();
    assert_eq!(of("/home/aaa"), catalogue::HOME_REJECTS_MAX);
    assert_eq!(of("/home/zoe"), 3, "{:?}", r.rejected);
    assert!(r.inode.is_empty());
}

/// A user can fill a directory with any number of entries, or link many
/// directories to one large one. The `*`s of one pattern examine at most
/// `GLOB_SCAN_MAX` entries per home, and say so when they stop.
#[test]
fn entries_examined_are_capped_per_home() {
    let tmp = tempfile::tempdir().unwrap();
    let home = |u: &str| tmp.path().join("home").join(u);
    let fill = |dir: &Path, n: usize| {
        fs::create_dir_all(dir).unwrap();
        for i in 0..n {
            fs::write(dir.join(format!("f{i}")), "").unwrap();
        }
    };
    // Not one directory among them, so the limit on results never applies.
    let node = home("alice").join(".nvm/versions/node");
    fill(&node, catalogue::GLOB_SCAN_MAX + 1);
    // Exactly at the limit is not a cut.
    let full = home("carol").join(".nvm/versions/node");
    fill(&full, catalogue::GLOB_SCAN_MAX);
    // 128 links to one directory: each is small enough, together they are not.
    fill(&home("bob").join("big"), 100);
    let packages = home("bob").join(".volta/tools/image/packages");
    fs::create_dir_all(&packages).unwrap();
    for i in 0..catalogue::GLOB_MAX {
        symlink(home("bob").join("big"), packages.join(format!("p{i}"))).unwrap();
    }
    let last = home("zoe").join(".nvm/versions/node/v1/bin/claude");
    write_exe(&last, "x");
    let r = resolve(&shipped_under(tmp.path())).unwrap();
    let told: Vec<_> = r
        .rejected
        .iter()
        .filter(|m| m.contains("more than 1024 entries"))
        .collect();
    let of = |p: &str| told.iter().filter(|m| m.contains(p)).count();
    let search = ("node/*/bin: ", "packages/*/*/bin: ");
    assert_eq!(of(search.0), 1, "{:?}", r.rejected);
    assert_eq!(of(search.1), 1, "{:?}", r.rejected);
    assert_eq!(of("/home/carol/"), 0, "{:?}", r.rejected);
    assert_eq!(row(&r, &last), Some(("claude", tags::AGENT)));
}

/// A chain of long symlinks takes milliseconds to follow, and a user can
/// point every name, or every version directory, at one. The time spent on
/// one home is limited; the next home is still searched.
#[test]
fn time_spent_on_one_home_is_capped() {
    let tmp = tempfile::tempdir().unwrap();
    let home = |u: &str| tmp.path().join("home").join(u);
    let f = shipped_under(tmp.path());
    // `mallory`: every name in 32 versions. `eve`: 128 empty versions.
    for (user, versions, names) in [("eve", 128, false), ("mallory", 32, true)] {
        let chain = home(user).join("c");
        fs::create_dir_all(chain.join("a")).unwrap();
        fs::create_dir_all(chain.join("x/bin")).unwrap();
        let mut prev = "x".to_owned();
        for i in 0..36 {
            let link = format!("l{i}");
            symlink(format!("{}{prev}", "a/../".repeat(800)), chain.join(&link)).unwrap();
            prev = link;
        }
        let slow = chain.join(&prev);
        let node = home(user).join(".nvm/versions/node");
        fs::create_dir_all(&node).unwrap();
        let bin = home(user).join("bin");
        fs::create_dir_all(&bin).unwrap();
        for name in f
            .entries
            .iter()
            .flat_map(|e| &e.exe)
            .collect::<BTreeSet<_>>()
        {
            symlink(&slow, bin.join(name)).unwrap();
        }
        for v in 0..versions {
            let version = node.join(format!("v{v}"));
            if names {
                fs::create_dir_all(&version).unwrap();
                symlink(&bin, version.join("bin")).unwrap();
            } else {
                symlink(&slow, version).unwrap();
            }
        }
    }
    let last = home("zoe").join(".local/bin/claude");
    write_exe(&last, "x");
    let r = resolve(&f).unwrap();
    for user in ["eve", "mallory"] {
        let told = format!("home/{user}: searching this home took over 2 s");
        assert_eq!(
            r.rejected.iter().filter(|m| m.contains(&told)).count(),
            1,
            "{:?}",
            r.rejected
        );
    }
    assert_eq!(row(&r, &last), Some(("claude", tags::AGENT)));
}

/// A user chooses the names of version directories, and the messages go to
/// the log: a newline in one must not start a line of its own.
#[test]
fn rejections_hold_no_control_characters() {
    let tmp = tempfile::tempdir().unwrap();
    let other = tmp.path().join("home/bob/tools/thing");
    write_exe(&other, "x");
    let dir = other.parent().unwrap();
    fs::set_permissions(dir, fs::Permissions::from_mode(0o777)).unwrap();
    let node = tmp.path().join("home/mallory/.nvm/versions/node");
    let bin = node.join("v1\ncatalogue: forged\x1b[2K/bin");
    fs::create_dir_all(&bin).unwrap();
    symlink(&other, bin.join("claude")).unwrap();
    let r = resolve(&shipped_under(tmp.path())).unwrap();
    assert_eq!(r.rejected.len(), 1, "{:?}", r.rejected);
    assert!(
        !r.rejected[0].contains(char::is_control),
        "{:?}",
        r.rejected
    );
}

/// The shipped rows that do not depend on the host, against the 1024-row
/// `CATALOGUE_ARGV` and `UNSAFE_FLAGS` maps: at most half, for the same
/// add-before-remove reason.
#[test]
fn shipped_argv_and_flag_rows_fit_their_maps() {
    let r = shipped_offline();
    eprintln!("argv rows {}, flag rows {}", r.argv.len(), r.flags.len());
    assert!(r.argv.len() <= 512, "{}", r.argv.len());
    assert!(r.flags.len() <= 512, "{}", r.flags.len());
    assert!(r.unmatchable.is_empty(), "{:?}", r.unmatchable);
}

/// The shipped agents found by executable name, with the flags that turn
/// their own approval prompts off.
#[test]
fn shipped_agents_by_name() {
    for (id, names, flags) in [
        ("opencode", &["opencode"][..], &["--auto"][..]),
        ("antigravity", &["agy"], &["--dangerously-skip-permissions"]),
        ("qwen", &["qwen"], &["--yolo", "--approval-mode=yolo"]),
        ("crush", &["crush"], &["--yolo", "-y"]),
        ("droid", &["droid"], &["--skip-permissions-unsafe"]),
        ("llxprt", &["llxprt"], &["--yolo", "--approval-mode=yolo"]),
        ("hermes", &["hermes-agent", "hermes-acp"], &["--yolo"]),
        ("goose", &["goose-tui"], &[]),
    ] {
        for name in names {
            let tmp = tempfile::tempdir().unwrap();
            let exe = tmp.path().join("home/alice/.local/bin").join(name);
            write_exe(&exe, "#!/bin/sh\n");
            let r = resolve(&shipped_under(tmp.path())).unwrap();
            assert_eq!(row(&r, &exe), Some((id, tags::AGENT)), "{name}");
        }
        let r = shipped_offline();
        for flag in flags {
            assert!(shipped_flag(&r, id, flag), "{id} {flag}");
        }
    }
}

/// `npx <package>` and `pnpm dlx <package>` of every npm-published agent.
#[test]
fn shipped_agents_by_npm_package() {
    let r = shipped_offline();
    for (id, package) in [
        ("copilot", "@github/copilot"),
        ("opencode", "opencode-ai"),
        ("opencode", "@opencode/cli"),
        ("qwen", "@qwen-code/qwen-code"),
        ("crush", "@charmland/crush"),
        ("droid", "droid"),
        ("droid", "@factory/cli"),
        ("grok", "@xai-official/grok"),
        ("llxprt", "@vybestack/llxprt-code"),
        ("goose", "@aaif/goose"),
    ] {
        for class in [interp::NPX, interp::PNPM] {
            let key = catalogue::arg_key(class, package).unwrap();
            let e = r.argv.get(&key).unwrap_or_else(|| panic!("{package}"));
            assert_eq!((r.name(e.id), e.self_tags), (Some(id), tags::AGENT));
        }
    }
}

/// Flags of the older entries that only have a two-word or newer spelling.
#[test]
fn shipped_agents_flag_their_documented_spellings() {
    let r = shipped_offline();
    for (id, flag) in [
        ("claude", "--permission-mode=bypassPermissions"),
        ("codex", "--sandbox=danger-full-access"),
        ("gemini", "--approval-mode=yolo"),
        ("gemini", "-y"),
        ("aider", "--yes-always"),
        ("copilot", "--yolo"),
        ("copilot", "--allow-all"),
        ("copilot", "--allow-all-tools"),
        ("grok", "--always-approve"),
        ("grok", "--yolo"),
    ] {
        assert!(shipped_flag(&r, id, flag), "{id} {flag}");
    }
    // Keeps Copilot working until the task is done; approvals stay on.
    assert!(!shipped_flag(&r, "copilot", "--autopilot"));
}

/// `copilot` is also the AWS Copilot CLI, `goose` a database migration
/// tool, `grok` a log-pattern tool and `hermes` a JavaScript engine: a file
/// with one of those bare names stays untagged wherever it is installed.
#[test]
fn colliding_names_stay_untagged() {
    let tmp = tempfile::tempdir().unwrap();
    for name in ["copilot", "goose", "grok", "hermes"] {
        for dir in ["usr/bin", "usr/local/bin"] {
            write_exe(&tmp.path().join(dir).join(name), name);
        }
        for home in ["root", "home/alice"] {
            for bin in HOME_BINS {
                let dir = tmp.path().join(home).join(bin);
                write_exe(&dir.join(name), name);
            }
        }
    }
    let r = resolve(&shipped_under(tmp.path())).unwrap();
    assert!(r.inode.is_empty(), "{:?}", r.inode);
    // Nor by file name anywhere, nor as an npx package of that bare name.
    for name in ["copilot", "goose", "grok", "hermes"] {
        for class in [interp::BASENAME, interp::NPX, interp::PNPM] {
            let key = catalogue::arg_key(class, name).unwrap();
            assert!(!r.argv.contains_key(&key), "{name}");
        }
    }
}

/// The colliding agents are found at paths only they use.
#[test]
fn colliding_agents_are_tagged_by_their_own_paths() {
    let loader = "lib/node_modules/@github/copilot/npm-loader.js";
    let mut cases = vec![
        ("copilot", format!("usr/{loader}")),
        ("copilot", format!("usr/local/{loader}")),
    ];
    for home in ["root", "home/alice"] {
        for prefix in [
            ".npm-global",
            ".nvm/versions/node/v24.1.0",
            ".local/share/fnm/node-versions/v24.1.0/installation",
            ".local/share/mise/installs/node/24.1.0",
            ".asdf/installs/nodejs/24.1.0",
            ".volta/tools/image/packages/@github/copilot",
        ] {
            cases.push(("copilot", format!("{home}/{prefix}/{loader}")));
        }
        cases.push(("grok", format!("{home}/.grok/bin/grok")));
        let hermes = ".hermes/hermes-agent/.hermes/bin/hermes";
        cases.push(("hermes", format!("{home}/{hermes}")));
    }
    for (id, path) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let exe = tmp.path().join(&path);
        write_exe(&exe, "#!/bin/sh\n");
        let r = resolve(&shipped_under(tmp.path())).unwrap();
        assert_eq!(row(&r, &exe), Some((id, tags::AGENT)), "{path}");
    }
}

/// DET-6: servers whose packages name their unit and executable, matched
/// like Tomcat. The files here are the test's own, so each is found and then
/// refused; `unit_entry_resolves_to_web_unit_rows_only` covers the rows.
#[test]
fn shipped_services_by_unit() {
    let jvm = "usr/lib/jvm/java-21/bin/java";
    for (id, exe, units) in [
        (
            "jetty",
            jvm,
            &["jetty.service", "jetty9.service", "jetty12.service"][..],
        ),
        ("solr", jvm, &["solr.service"]),
        ("activemq", jvm, &["activemq.service"]),
        ("openfire", jvm, &["openfire.service"]),
        ("elasticsearch", jvm, &["elasticsearch.service"]),
        (
            "elasticsearch",
            "usr/share/elasticsearch/jdk/bin/java",
            &["elasticsearch.service"],
        ),
        (
            "grafana",
            "usr/share/grafana/bin/grafana",
            &["grafana-server.service"],
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(exe);
        write_exe(&path, "x");
        let r = resolve(&shipped_under(tmp.path())).unwrap();
        let from = format!("{id}: {} -> ", path.display());
        assert!(
            r.rejected.iter().any(|m| m.starts_with(&from)),
            "{from}{:?}",
            r.rejected
        );
        assert!(!r.inode.contains_key(&key_of(&path)), "{id}");
        let f = CatalogueFile::shipped();
        let e = f.entries.iter().find(|e| e.id == id).unwrap();
        assert_eq!(e.units, units, "{id}");
        assert_eq!(e.tags, [catalogue::Tag::WebRuntime], "{id}");
    }
}

/// `exec.web-deny` lists python and perl, so a server written in either
/// would record its own starts. None ships.
#[test]
fn no_shipped_service_runs_on_a_denied_interpreter() {
    for e in &CatalogueFile::shipped().entries {
        if e.tags.contains(&catalogue::Tag::WebRuntime) {
            for x in e.exe.iter().chain(&e.scripts) {
                assert!(!x.contains("python") && !x.contains("perl"), "{x}");
            }
        }
    }
}

/// The refresh runs every 30 seconds. Ten users with thirty versions in
/// each of two version managers must stay far below that.
#[test]
fn refresh_time_with_many_version_directories() {
    let tmp = tempfile::tempdir().unwrap();
    for u in 0..10 {
        let home = tmp.path().join(format!("home/u{u}"));
        for v in 0..30 {
            for bin in [
                format!(".nvm/versions/node/v{v}/bin"),
                format!(".local/share/mise/installs/node/{v}/bin"),
            ] {
                for name in ["node", "npm", "npx", "claude"] {
                    write_exe(&home.join(&bin).join(name), "x");
                }
            }
        }
    }
    let f = shipped_under(tmp.path());
    let t = Instant::now();
    let r = resolve(&f).unwrap();
    let took = t.elapsed();
    eprintln!("600 version directories, {} rows: {took:?}", r.inode.len());
    assert!(took < catalogue::REFRESH_INTERVAL / 3, "{took:?}");
}

/// A round of a [`Gatherer`]: the file, what each home gave (inode numbers of
/// `agent` files), and the homes that did not answer.
fn round(file: &CatalogueFile, gave: &[(&str, &[u64])], held: &[&str]) -> Round {
    let part = |home: &str| Part::new(What::Home, home);
    let found = |home: &str, ino: u64| Found {
        entry: 0,
        name: 0,
        dir: 0,
        path: RawPath(format!("{home}/{ino}").into()),
        canon: RawPath(format!("{home}/{ino}").into()),
        rooted: false,
        system: false,
        home: Some(RawPath(home.into())),
        outside: false,
        key: Some((1, ino)),
        magic: None,
        problem: None,
    };
    Round {
        file: Some(Ok((file.clone(), true))),
        answers: gave
            .iter()
            .map(|(home, inos)| {
                let found = inos.iter().map(|i| found(home, *i)).collect();
                let cut = Vec::new();
                (part(home), Answer { found, cut })
            })
            .collect(),
        unanswered: held.iter().map(|h| part(h)).collect(),
        ended: None,
    }
}

fn agent_file(extra: &str) -> CatalogueFile {
    CatalogueFile::parse(&format!(
        "search_paths = [\"/home/*/bin\"]\n\
         [[entry]]\nid = \"agent\"\ntags = [\"AGENT\"]\nexe = [\"agent\"{extra}]\n"
    ))
    .unwrap()
}

/// What an earlier daemon left: a row of the held home (5), one that nobody
/// has any more (6), and one with trust (7).
fn left_by_an_earlier_daemon() -> FakeMaps {
    let mut maps = FakeMaps::default();
    for (ino, tags) in [(5, tags::AGENT), (6, tags::AGENT), (7, tags::PKG_MANAGER)] {
        maps.keys.inode.insert(ikey(ino));
        maps.rows.insert(ikey(ino), entry(1, tags));
    }
    maps.keys
        .argv
        .insert(catalogue::arg_key(interp::NODE, "old").unwrap());
    maps
}

fn inodes(maps: &FakeMaps) -> Vec<u64> {
    maps.keys.inode.iter().map(|k| k.ino).collect()
}

#[test]
fn at_start_a_home_without_an_answer_loses_no_row() {
    let (file, mut maps) = (agent_file(""), left_by_an_earlier_daemon());
    let mut r = Refresher::new();
    let now = Instant::now();
    r.refresh_round(
        round(&file, &[("/home/a", &[1])], &["/home/b"]),
        &mut maps,
        now,
    )
    .unwrap();
    // Not the row with trust: its file may be gone, and its number used again.
    assert_eq!(inodes(&maps), [1, 5, 6]);
    assert!(maps.keys.argv.is_empty(), "the file says all about those");

    // It stays that way until every home has answered.
    r.refresh_round(
        round(&file, &[("/home/a", &[2])], &["/home/b"]),
        &mut maps,
        now,
    )
    .unwrap();
    assert_eq!(inodes(&maps), [2, 5, 6]);
    let all: &[(&str, &[u64])] = &[("/home/a", &[2]), ("/home/b", &[5])];
    r.refresh_round(round(&file, all, &[]), &mut maps, now)
        .unwrap();
    assert_eq!(inodes(&maps), [2, 5]);
}

#[test]
fn a_home_that_stops_answering_keeps_what_it_gave() {
    let (file, mut maps) = (agent_file(""), FakeMaps::default());
    let mut r = Refresher::new();
    let now = Instant::now();
    let all: &[(&str, &[u64])] = &[("/home/a", &[1, 2]), ("/home/b", &[5])];
    r.refresh_round(round(&file, all, &[]), &mut maps, now)
        .unwrap();
    r.refresh_round(
        round(&file, &[("/home/a", &[2])], &["/home/b"]),
        &mut maps,
        now,
    )
    .unwrap();
    assert_eq!(inodes(&maps), [2, 5], "one that answers is still followed");

    // Also under a new catalogue, which its old answer does not fit.
    let new = agent_file(", \"other\"");
    r.refresh_round(
        round(&new, &[("/home/a", &[2])], &["/home/b"]),
        &mut maps,
        now,
    )
    .unwrap();
    assert_eq!(inodes(&maps), [2, 5]);
    // A home that is gone, not one without an answer.
    r.refresh_round(round(&new, &[("/home/a", &[2])], &[]), &mut maps, now)
        .unwrap();
    assert_eq!(inodes(&maps), [2]);
}

/// The search path that is missing can have the file that a user's link leads to.
#[test]
fn a_link_changes_no_row_while_a_search_path_has_no_answer() {
    let file = |extra: &str| {
        CatalogueFile::parse(&format!(
            "search_paths = [\"/usr/local/bin\", \"/home/*/bin\"]\n\
             [[entry]]\nid = \"agent\"\ntags = [\"AGENT\"]\nexe = [\"agent\"{extra}]\n\
             [[entry]]\nid = \"other\"\ntags = [\"PKG_INSTALL\"]\nexe = [\"other\"]\n"
        ))
        .unwrap()
    };
    let (file, changed) = (file(""), file(", \"new\""));
    let search = Part::new(What::Search, "/usr/local/bin");
    // Of `/home/a`: a file of its own (1), and links to the system's, for the
    // entry that has the row (6), for another one (5), and without a row (8).
    let of_home = |file: &CatalogueFile, inos: &[u64]| {
        let mut r = round(file, &[("/home/a", inos)], &[]);
        for f in r.answers.values_mut().flat_map(|a| &mut a.found) {
            let (_, ino) = f.key.unwrap();
            (f.entry, f.system) = (usize::from(ino != 6), ino != 1);
        }
        r
    };
    let mut maps = left_by_an_earlier_daemon();
    let mut r = Refresher::new();
    let held = |r: &mut Refresher, maps: &mut FakeMaps, file, homes: &[&[u64]], want: &[u64]| {
        for inos in homes {
            let mut round = of_home(file, inos);
            round.unanswered.insert(search.clone());
            r.refresh_round(round, maps, Instant::now()).unwrap();
            assert_eq!(inodes(maps), want);
            assert_eq!(maps.rows[&ikey(5)], entry(1, tags::AGENT));
            assert_eq!(maps.rows[&ikey(8)], entry(2, tags::PKG_INSTALL));
        }
    };
    // Row 6 also stays when the link to it is gone.
    let homes: &[&[u64]] = &[&[1, 5, 6, 8], &[1, 5, 8], &[1, 5, 8]];
    held(&mut r, &mut maps, &file, homes, &[1, 5, 6, 8]);

    let mut all = of_home(&file, &[1, 5, 8]);
    let mut found = all.answers.values().next().unwrap().found[1].clone();
    (found.entry, found.rooted, found.home) = (0, true, None);
    let answer = Answer {
        found: vec![found],
        cut: Vec::new(),
    };
    all.answers.insert(search.clone(), answer);
    r.refresh_round(all, &mut maps, Instant::now()).unwrap();
    // What it answered counts when it stops answering, and its row stays when
    // that no longer fits the catalogue file.
    held(&mut r, &mut maps, &file, &homes[1..], &[1, 5, 8]);
    held(&mut r, &mut maps, &changed, &homes[1..], &[1, 5, 8]);
}

#[test]
fn a_catalogue_file_without_an_answer_changes_nothing() {
    let mut maps = left_by_an_earlier_daemon();
    let mut r = Refresher::new();
    let none = Round {
        unanswered: [Part::new(What::File, "/etc/trueroot/catalogue.toml")].into(),
        ..Round::default()
    };
    assert_eq!(none.missing(), ["/etc/trueroot/catalogue.toml"]);
    assert!(r.refresh_round(none, &mut maps, Instant::now()).is_err());
    assert_eq!(inodes(&maps), [5, 6, 7]);
    assert!(maps.ops.borrow().is_empty());
}

/// Rows that are only kept must not take the room of those that are known.
#[test]
fn kept_rows_give_way_when_the_map_is_full() {
    let (file, mut maps) = (agent_file(""), FakeMaps::default());
    for ino in 0..4096 {
        maps.keys.inode.insert(ikey(1000 + ino));
    }
    let mut r = Refresher::new();
    let partial = round(&file, &[("/home/a", &[1])], &["/home/b"]);
    r.refresh_round(partial, &mut maps, Instant::now()).unwrap();
    assert_eq!(inodes(&maps), [1]);
    let ops = maps.ops.borrow();
    assert_eq!(ops.last().unwrap(), "put inode 1", "room first");
}
