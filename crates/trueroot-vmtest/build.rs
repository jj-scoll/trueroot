//! Embeds what `packaging/pack.sh` packs besides the binary, for the
//! `install` scenario: a new unit, profile, pack or rule needs no list here.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::{env, fs, io};

const DIRS: &[&str] = &["packaging", "crates/trueroot/assets/sigma"];

fn main() -> io::Result<()> {
    let repo = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("set by cargo"))
        .join("../..")
        .canonicalize()?;
    let mut files = Vec::new();
    for dir in DIRS {
        println!("cargo:rerun-if-changed={}", repo.join(dir).display());
        walk(&repo.join(dir), &mut files)?;
    }
    files.sort();
    let mut out = String::from("&[\n");
    for f in &files {
        let name = f.strip_prefix(&repo).expect("walked from repo");
        writeln!(out, "    ({name:?}, include_str!({f:?})),").expect("writing to a String");
    }
    out.push(']');
    let to = PathBuf::from(env::var_os("OUT_DIR").expect("set by cargo"));
    fs::write(to.join("release_tree.rs"), out)
}

fn walk(dir: &Path, files: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            walk(&entry.path(), files)?;
        } else {
            files.push(entry.path());
        }
    }
    Ok(())
}
