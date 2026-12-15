//! `cargo xtask sigma-boundary-check`: the Sigma evaluator comes from
//! `wazuh-detection-as-code`, whose `schema/wcs-fields.txt` must never be
//! compiled into trueroot. This proves, from `cargo metadata` (not
//! `Cargo.lock` text), that exactly one package comes from that repository,
//! and that its directory neither names `wcs-fields`, nor has a build
//! script, nor includes a file from outside itself.

use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use anyhow::{Context, Result, bail};
use serde_json::Value;

/// The repository the evaluator is fetched from.
pub const GIT: &str = "https://github.com/jj-scoll/wazuh-detection-as-code";
/// The evaluator's package name.
pub const PACKAGE: &str = "sigma-eval";

/// Failures when the number of packages whose `source` is `git+<git>…` is
/// not exactly one.
pub fn check_metadata(meta: &Value, git: &str) -> Vec<String> {
    let from_git: Vec<&str> = from_git(meta, git)
        .map(|p| p["name"].as_str().unwrap_or("?"))
        .collect();
    if from_git.len() == 1 {
        vec![]
    } else {
        vec![format!(
            "{} packages come from {git}, expected 1: {from_git:?}",
            from_git.len()
        )]
    }
}

/// The packages whose `source` is the evaluator's repository.
fn from_git<'a>(meta: &'a Value, git: &'a str) -> impl Iterator<Item = &'a Value> {
    packages(meta).filter(move |p| p["source"].as_str().is_some_and(|s| from_repo(s, git)))
}

fn packages(meta: &Value) -> impl Iterator<Item = &Value> {
    meta["packages"].as_array().into_iter().flatten()
}

/// `source` is `git+<git>`, optionally followed by `.git`, then `?…` or `#…`.
fn from_repo(source: &str, git: &str) -> bool {
    let Some(rest) = source
        .strip_prefix("git+")
        .and_then(|s| s.strip_prefix(git))
    else {
        return false;
    };
    let rest = rest.strip_prefix(".git").unwrap_or(rest);
    rest.is_empty() || rest.starts_with('?') || rest.starts_with('#')
}

/// Failures for the crate checked out at `dir`.
pub fn check_crate_dir(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut files = Vec::new();
    walk(dir, &mut files, &mut out);
    let root = normalize(dir);
    for f in &files {
        let rel = f.strip_prefix(dir).unwrap_or(f).display().to_string();
        let bytes = match fs::read(f) {
            Ok(b) => b,
            Err(e) => {
                out.push(format!("{rel}: {e}"));
                continue;
            }
        };
        let text = String::from_utf8_lossy(&bytes);
        if text.contains("wcs-fields") {
            out.push(format!("{rel}: names wcs-fields"));
        }
        if f.file_name().is_some_and(|n| n == "build.rs") {
            out.push(format!("{rel}: a build script"));
        }
        if f.file_name().is_some_and(|n| n == "Cargo.toml") {
            let base = f.parent().unwrap_or(dir);
            out.extend(
                check_manifest(&text, base, &root)
                    .into_iter()
                    .map(|m| format!("{rel}: {m}")),
            );
        }
        if f.extension().is_some_and(|e| e == "rs") {
            let base = f.parent().unwrap_or(dir);
            for m in includes(&text).into_iter().chain(path_attributes(&text)) {
                match m {
                    Include::Literal(name, path) => {
                        if !normalize(&base.join(path)).starts_with(&root) {
                            out.push(format!("{rel}: {name}!(\"{path}\") leaves the crate"));
                        }
                    }
                    Include::NonLiteral(name) => {
                        out.push(format!("{rel}: {name}! with a non-literal path"));
                    }
                }
            }
        }
    }
    out
}

/// A manifest's failures: a `package.build` other than `false` (however
/// the key is spelled), and a target (`lib`, `bin`, `test`, `bench`,
/// `example`) whose `path` resolves outside `root`. Parsed as TOML, so
/// dotted keys and inline tables count.
fn check_manifest(text: &str, base: &Path, root: &Path) -> Vec<String> {
    let doc: toml::Table = match toml::from_str(text) {
        Ok(d) => d,
        Err(e) => return vec![format!("does not parse: {e}")],
    };
    let mut out = Vec::new();
    match doc.get("package").and_then(|p| p.get("build")) {
        None | Some(toml::Value::Boolean(false)) => {}
        Some(v) => out.push(format!("sets a build key (build = {v:?})")),
    }
    let lib = doc.get("lib").into_iter();
    let arrays = ["bin", "test", "bench", "example"]
        .into_iter()
        .filter_map(|k| doc.get(k)?.as_array())
        .flatten();
    for target in lib.chain(arrays) {
        match target.get("path") {
            None => {}
            Some(toml::Value::String(p)) => {
                if !normalize(&base.join(p)).starts_with(root) {
                    out.push(format!("target path \"{p}\" leaves the crate"));
                }
            }
            Some(v) => out.push(format!("target path {v:?} is not a string")),
        }
    }
    out
}

/// Each `path = "…"` inside an attribute (`#[path = …]`, and inside
/// `cfg_attr`), as an include named `path`: a module file is code pulled in
/// from that path.
fn path_attributes(text: &str) -> Vec<Include<'_>> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(i) = text[from..].find("#[") {
        let start = from + i + 2;
        let mut depth = 1;
        let mut end = text.len();
        for (j, c) in text[start..].char_indices() {
            match c {
                '[' => depth += 1,
                ']' => {
                    depth -= 1;
                    if depth == 0 {
                        end = start + j;
                        break;
                    }
                }
                _ => {}
            }
        }
        from = end.min(text.len());
        let attr = &text[start..from];
        let mut k = 0;
        while let Some(i) = attr[k..].find("path") {
            let at = k + i;
            k = at + 4;
            let before = attr[..at].chars().next_back();
            let after = &attr[k..];
            if before.is_some_and(|c| c.is_alphanumeric() || c == '_')
                || after.starts_with(|c: char| c.is_alphanumeric() || c == '_')
            {
                continue;
            }
            let Some(v) = after.trim_start().strip_prefix('=') else {
                continue;
            };
            let lit = v.trim_start().strip_prefix('"').and_then(|a| {
                let end = a.find('"')?;
                (!a[..end].contains('\\')).then_some(&a[..end])
            });
            out.push(match lit {
                Some(l) => Include::Literal("path", l),
                None => Include::NonLiteral("path"),
            });
        }
    }
    out
}

/// Every regular file under `dir`, in sorted order. A symlink is a failure,
/// since an include through one could leave the crate.
fn walk(dir: &Path, files: &mut Vec<PathBuf>, out: &mut Vec<String>) {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => {
            out.push(format!("{}: {e}", dir.display()));
            return;
        }
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    paths.sort();
    for p in paths {
        match fs::symlink_metadata(&p) {
            Ok(m) if m.file_type().is_symlink() => {
                out.push(format!("{}: a symlink", p.display()));
            }
            Ok(m) if m.is_dir() => walk(&p, files, out),
            Ok(_) => files.push(p),
            Err(e) => out.push(format!("{}: {e}", p.display())),
        }
    }
}

enum Include<'a> {
    Literal(&'static str, &'a str),
    NonLiteral(&'static str),
}

/// Each `include_str!`, `include_bytes!` or `include!` in `text`, with its
/// path when the argument is one plain string literal (no escapes). Comments
/// are scanned too, which can only add failures.
fn includes(text: &str) -> Vec<Include<'_>> {
    let mut out = Vec::new();
    for name in ["include_str", "include_bytes", "include"] {
        let pat = format!("{name}!");
        let mut from = 0;
        while let Some(i) = text[from..].find(&pat) {
            let at = from + i;
            from = at + pat.len();
            let before = text[..at].chars().next_back();
            if before.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                continue;
            }
            let lit = text[from..]
                .trim_start()
                .strip_prefix('(')
                .map(str::trim_start)
                .and_then(|a| a.strip_prefix('"'))
                .and_then(|a| {
                    let end = a.find('"')?;
                    let (l, tail) = (&a[..end], &a[end + 1..]);
                    (!l.contains('\\') && tail.trim_start().starts_with(')')).then_some(l)
                });
            out.push(match lit {
                Some(l) => Include::Literal(name, l),
                None => Include::NonLiteral(name),
            });
        }
    }
    out
}

/// `p` with `.` and `..` removed lexically.
fn normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            c => out.push(c),
        }
    }
    out
}

/// Runs both checks on the resolved dependency graph of the workspace at
/// `root`. The crates inspected are those whose source is [`GIT`], whatever
/// their name; with none the check is skipped.
pub fn run(root: &Path) -> Result<ExitCode> {
    let output = Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .args(["metadata", "--format-version", "1", "--locked"])
        .current_dir(root)
        .stderr(Stdio::inherit())
        .output()
        .context("running cargo metadata")?;
    if !output.status.success() {
        bail!("cargo metadata failed: {}", output.status);
    }
    let meta: Value = serde_json::from_slice(&output.stdout).context("parsing cargo metadata")?;
    let pkgs: Vec<&Value> = from_git(&meta, GIT).collect();
    let Some(pkg) = pkgs.first() else {
        println!("sigma-boundary-check: no dependency from {GIT}; skipped");
        return Ok(ExitCode::SUCCESS);
    };
    let mut failures = check_metadata(&meta, GIT);
    for p in &pkgs {
        let name = p["name"].as_str().unwrap_or("?");
        match p["manifest_path"]
            .as_str()
            .and_then(|m| Path::new(m).parent())
        {
            Some(dir) => failures.extend(check_crate_dir(dir)),
            None => failures.push(format!("{name} has no manifest_path")),
        }
    }
    if failures.is_empty() {
        let name = pkg["name"].as_str().unwrap_or(PACKAGE);
        let source = pkg["source"].as_str().unwrap_or("");
        let rev = source.rsplit_once('#').map_or(source, |(_, r)| r);
        println!("sigma-boundary-check: ok ({name} {rev})");
        Ok(ExitCode::SUCCESS)
    } else {
        for f in &failures {
            eprintln!("sigma-boundary-check: {f}");
        }
        Ok(ExitCode::FAILURE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn crate_dir(lib: &str) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path().join("src")).unwrap();
        fs::write(
            d.path().join("Cargo.toml"),
            "[package]\nname = \"sigma-eval\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(d.path().join("src/lib.rs"), lib).unwrap();
        d
    }

    #[test]
    fn clean_crate_passes() {
        let d = crate_dir("pub fn f() -> u32 { 1 }\n");
        assert_eq!(check_crate_dir(d.path()), Vec::<String>::new());
    }

    #[test]
    fn planted_wcs_fields_fails() {
        let d = crate_dir("// see schema/wcs-fields.txt\npub fn f() {}\n");
        assert!(!check_crate_dir(d.path()).is_empty());
    }

    #[test]
    fn build_rs_fails() {
        let d = crate_dir("pub fn f() {}\n");
        fs::write(d.path().join("build.rs"), "fn main() {}\n").unwrap();
        assert!(!check_crate_dir(d.path()).is_empty());

        let d = crate_dir("pub fn f() {}\n");
        fs::write(
            d.path().join("Cargo.toml"),
            "[package]\nname = \"sigma-eval\"\nbuild = \"gen.rs\"\n",
        )
        .unwrap();
        assert!(!check_crate_dir(d.path()).is_empty());
    }

    fn manifest(d: &tempfile::TempDir, text: &str) -> Vec<String> {
        fs::write(d.path().join("Cargo.toml"), text).unwrap();
        check_crate_dir(d.path())
    }

    /// Review item 1: a build key set by a dotted key, and a target whose
    /// `path` leaves the crate.
    #[test]
    fn manifest_build_and_target_paths() {
        let d = crate_dir("pub fn f() {}\n");
        let f = manifest(
            &d,
            "package.name = \"sigma-eval\"\npackage.build = \"gen.rs\"\n",
        );
        assert!(f.iter().any(|m| m.contains("build")), "{f:?}");
        let f = manifest(&d, "[package]\nname = \"sigma-eval\"\nbuild = false\n");
        assert_eq!(f, Vec::<String>::new());
        let f = manifest(
            &d,
            "[package]\nname = \"sigma-eval\"\n[lib]\npath = \"../../schema/lib.rs\"\n",
        );
        assert!(f.iter().any(|m| m.contains("leaves the crate")), "{f:?}");
        let f = manifest(
            &d,
            "[package]\nname = \"sigma-eval\"\n[[bin]]\nname = \"x\"\npath = \"/etc/x.rs\"\n",
        );
        assert!(f.iter().any(|m| m.contains("leaves the crate")), "{f:?}");
        let f = manifest(
            &d,
            "[package]\nname = \"sigma-eval\"\n[lib]\npath = \"src/lib.rs\"\n",
        );
        assert_eq!(f, Vec::<String>::new());
        let f = manifest(&d, "[package\n");
        assert!(f.iter().any(|m| m.contains("does not parse")), "{f:?}");
    }

    /// Review item 1: `#[path = …]` on a module is an include by another name.
    #[test]
    fn path_attribute_leaving_crate_fails() {
        let d = crate_dir("#[path = \"../../schema/fields.rs\"]\nmod fields;\n");
        let f = check_crate_dir(d.path());
        assert!(f.iter().any(|m| m.contains("leaves the crate")), "{f:?}");
        let d = crate_dir("#[cfg_attr(unix, path = \"/etc/x.rs\")]\nmod x;\n");
        let f = check_crate_dir(d.path());
        assert!(f.iter().any(|m| m.contains("leaves the crate")), "{f:?}");
        let d = crate_dir("#[path = \"inner/x.rs\"]\nmod x;\n");
        fs::create_dir_all(d.path().join("src/inner")).unwrap();
        fs::write(d.path().join("src/inner/x.rs"), "").unwrap();
        assert_eq!(check_crate_dir(d.path()), Vec::<String>::new());
    }

    #[test]
    fn include_leaving_crate_fails() {
        let d = crate_dir("const S: &str = include_str!(\"../../schema/x.txt\");\n");
        let f = check_crate_dir(d.path());
        assert!(f.iter().any(|m| m.contains("leaves the crate")), "{f:?}");
    }

    #[test]
    fn include_inside_crate_passes() {
        let d = crate_dir("const S: &str = include_str!(\"data/x.txt\");\n");
        fs::create_dir_all(d.path().join("src/data")).unwrap();
        fs::write(d.path().join("src/data/x.txt"), "x").unwrap();
        assert_eq!(check_crate_dir(d.path()), Vec::<String>::new());
    }

    #[test]
    fn include_with_non_literal_path_fails() {
        let d = crate_dir("const B: &[u8] = include_bytes!(concat!(env!(\"OUT_DIR\"), \"/x\"));\n");
        let f = check_crate_dir(d.path());
        assert!(f.iter().any(|m| m.contains("non-literal path")), "{f:?}");
    }

    #[test]
    fn symlink_fails() {
        let d = crate_dir("pub fn f() {}\n");
        std::os::unix::fs::symlink("/etc/hostname", d.path().join("src/x.txt")).unwrap();
        assert!(!check_crate_dir(d.path()).is_empty());
    }

    fn meta(sources: &[&str]) -> Value {
        let packages: Vec<Value> = sources
            .iter()
            .enumerate()
            .map(|(i, s)| {
                serde_json::json!({
                    "name": format!("p{i}"),
                    "source": s,
                    "manifest_path": format!("/x/p{i}/Cargo.toml"),
                })
            })
            .collect();
        serde_json::json!({ "packages": packages })
    }

    const SRC: &str = "git+https://github.com/jj-scoll/wazuh-detection-as-code?rev=0123#0123456789abcdef0123456789abcdef01234567";
    const REGISTRY: &str = "registry+https://github.com/rust-lang/crates.io-index";

    #[test]
    fn two_packages_from_source_fails() {
        assert!(!check_metadata(&meta(&[SRC, SRC, REGISTRY]), GIT).is_empty());
    }

    #[test]
    fn one_package_passes() {
        assert_eq!(
            check_metadata(&meta(&[SRC, REGISTRY]), GIT),
            Vec::<String>::new()
        );
    }

    /// Review item 2: the crate to inspect is chosen by source, not name.
    #[test]
    fn evaluator_is_chosen_by_source() {
        let mut m = meta(&[REGISTRY, SRC]);
        m["packages"][0]["name"] = serde_json::json!("sigma-eval");
        m["packages"][1]["name"] = serde_json::json!("renamed");
        let names: Vec<&str> = from_git(&m, GIT)
            .map(|p| p["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["renamed"]);
        assert_eq!(from_git(&meta(&[REGISTRY]), GIT).count(), 0);
    }

    #[test]
    fn no_package_from_source_fails() {
        assert!(!check_metadata(&meta(&[REGISTRY]), GIT).is_empty());
    }
}
