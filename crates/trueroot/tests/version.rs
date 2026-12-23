//! `trueroot --version` prints [`trueroot::VERSION`]: the workspace version,
//! and the commit when the binary was built from this repository's checkout.

use std::process::Command;

#[test]
fn version_prints_the_public_constant() {
    let out = Command::new(env!("CARGO_BIN_EXE_trueroot"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        format!("trueroot {}\n", trueroot::VERSION)
    );
}

#[test]
fn version_is_the_package_version_with_the_commit_as_build_metadata() {
    let head = Command::new("git")
        .args(["rev-parse", "--show-prefix", "--short=12", "HEAD"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok());
    let want = match head.as_deref().and_then(|s| s.split_once('\n')) {
        Some(("crates/trueroot/", commit)) => {
            format!("{}+{}", env!("CARGO_PKG_VERSION"), commit.trim())
        }
        // No git, or a source tree unpacked inside another repository.
        _ => env!("CARGO_PKG_VERSION").to_owned(),
    };
    assert_eq!(trueroot::VERSION, want);
}
