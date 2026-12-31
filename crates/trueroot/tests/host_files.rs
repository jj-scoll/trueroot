//! The process that looks up what a policy names.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use trueroot::helper;
use trueroot::host_files::{Failed, HostFiles, Source};
use trueroot::policy_maps::compile_source;
use trueroot::watched::Watched;
use trueroot_policy::{CompiledPolicy, SelfPaths, Warning};

fn source(dir: &Path, text: String) -> Source {
    helper::set_exe(Path::new(env!("CARGO_BIN_EXE_trueroot")));
    Source {
        text,
        own: SelfPaths {
            dirs: vec![dir.join("own")],
            ..Default::default()
        },
        dir: dir.join("policy"),
        first: false,
    }
}

fn class_of(dir: &Path) -> String {
    format!(
        "version = 2\n[[object_class]]\nid = \"c\"\nhook = \"file_open\"\n\
         paths = [\"{0}/*\", \"{0}/later\"]\n",
        dir.display()
    )
}

#[test]
fn a_helper_compiles_what_the_daemon_would() {
    let t = tempfile::tempdir().unwrap();
    let files = t.path().join("files");
    for dir in [&files, &t.path().join("own")] {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join("plain"), "").unwrap();
        fs::write(dir.join(OsStr::from_bytes(b"odd\xff\n")), "").unwrap();
    }
    // No wildcard finds a name that is not UTF-8, but this link leads there.
    symlink(OsStr::from_bytes(b"odd\xff\n"), files.join("link")).unwrap();
    let source = source(t.path(), class_of(&files));
    let (policy, here) = compile_source(&source.text, &source.own).unwrap();
    let there = HostFiles::new(|| false).compile(source).unwrap();
    assert_eq!(here.obj_class.len(), 2, "{here:?}");
    assert_eq!(there.policy, here);
    let list = Watched::of(&policy, &here).unwrap();
    assert_eq!(there.watched.unwrap().classes, list.classes);
}

#[test]
fn a_path_of_any_bytes_comes_back_as_it_was() {
    let t = tempfile::tempdir().unwrap();
    fs::write(t.path().join("plain"), "").unwrap();
    let source = source(t.path(), class_of(t.path()));
    let (_, mut policy) = compile_source(&source.text, &source.own).unwrap();
    let any = PathBuf::from(OsString::from_vec((1..=255).collect()));
    policy.obj_paths[0].1.clone_from(&any);
    policy.warnings.push(Warning::NotRead {
        class: "c".into(),
        path: any,
        count: 1,
    });
    let text = serde_json::to_string(&policy).unwrap();
    assert_eq!(
        serde_json::from_str::<CompiledPolicy>(&text).unwrap(),
        policy
    );
}

#[test]
fn a_policy_with_an_error_says_which() {
    let t = tempfile::tempdir().unwrap();
    let source = source(t.path(), "[[rule]\nid=".into());
    let here = compile_source(&source.text, &source.own).unwrap_err();
    let there = HostFiles::new(|| false).compile(source).err();
    assert_eq!(there, Some(Failed::Invalid(here.to_string())));
}
