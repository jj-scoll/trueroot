//! `cargo xtask licences` writes `THIRD-PARTY-LICENSES`, which
//! packaging/pack.sh puts in the release archive: the licence texts of every
//! crate linked into `trueroot` or its eBPF object, and of the linked code
//! that is no crate of ours (the Rust standard library, musl, SQLite, ...).
//! `cargo xtask licences-check` fails when the file is not what would be
//! written now.
//!
//! The texts come from the crate sources and the toolchains of the dev
//! shell, so run it there. A crate without a licence file is an error until
//! [`NO_LICENCE_FILE`] says which text covers it.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;

use crate::dist::TARGETS;

const FILE: &str = "THIRD-PARTY-LICENSES";

/// Texts that neither a crate nor a toolchain in the dev shell ships.
const KEPT: &str = "packaging/licences";

const INTRO: &str = "\
Third-party licences
====================

The trueroot binary is static: the code of the projects listed here is
compiled into it. trueroot itself is under LICENSE-MIT, its eBPF programs
under LICENSE-MIT or LICENSE-GPL-2.0; see NOTICE.

Part 1 lists the projects and gives, for each, the numbers of its texts in
part 2. The texts are those of the licence files the projects ship; where a
project ships none, its entry says what stands in. Copyright lines that are
only in the header of a source file are here for musl, not for the crates.
Where a project offers a choice of licences, all of its texts are here.
Crates that run only in the compiler (derive macros and what they are built
from) are listed too, because the code they generate is in the binary.

Written by `cargo xtask licences`; do not edit.
";

/// Where the text for a crate without a licence file comes from.
enum Covered {
    /// The licence files of this other linked crate (name, version).
    By(&'static str, &'static str),
    /// A file in [`KEPT`].
    Kept(&'static str),
}
use Covered::{By, Kept};

/// The linked crates (name, version) that ship no licence file at their
/// root, the text that covers each, and why. The version is part of the key,
/// so that an update is looked at again.
const NO_LICENCE_FILE: &[(&str, &str, Covered, &str)] = &[
    (
        "ascii_tree",
        "0.1.1",
        Kept("ascii_tree.txt"),
        "no copyright line is published",
    ),
    ("aya-ebpf", "0.3.0", By("aya", "0.16.0"), AYA),
    ("aya-ebpf-bindings", "0.3.0", By("aya", "0.16.0"), AYA),
    ("aya-ebpf-macros", "0.4.0", By("aya", "0.16.0"), AYA),
    (
        "cranelift-assembler-x64",
        "0.135.12",
        WASMTIME,
        WASMTIME_WHY,
    ),
    ("cranelift-bitset", "0.135.12", WASMTIME, WASMTIME_WHY),
    ("pulley-interpreter", "48.0.12", WASMTIME, WASMTIME_WHY),
    ("pulley-macros", "48.0.12", WASMTIME, WASMTIME_WHY),
    (
        "sigma-eval",
        "0.1.0",
        Kept("sigma-eval.txt"),
        "the licence of its repository",
    ),
    ("wasm-encoder", "0.245.1", WASM_TOOLS, WASM_TOOLS_WHY),
    ("wasmparser", "0.245.1", WASM_TOOLS, WASM_TOOLS_WHY),
    (
        "wasmtime-internal-component-util",
        "48.0.12",
        WASMTIME,
        WASMTIME_WHY,
    ),
    ("wasmtime-internal-core", "48.0.12", WASMTIME, WASMTIME_WHY),
    (
        "wasmtime-internal-jit-icache-coherence",
        "48.0.12",
        WASMTIME,
        WASMTIME_WHY,
    ),
    (
        "wasmtime-internal-versioned-export-macros",
        "48.0.12",
        WASMTIME,
        WASMTIME_WHY,
    ),
    ("yara-x", "1.25.0", Kept("yara-x.txt"), YARA_X),
    ("yara-x-macros", "1.25.0", Kept("yara-x.txt"), YARA_X),
    ("yara-x-parser", "1.25.0", Kept("yara-x.txt"), YARA_X),
];
const AYA: &str = "same repository as aya, whose licence files these are";
const WASMTIME: Covered = By("wasmtime", "48.0.12");
const WASMTIME_WHY: &str = "same repository as wasmtime, whose licence file this is";
const WASM_TOOLS: Covered = By("wasm-encoder", "0.254.2");
const WASM_TOOLS_WHY: &str = "licence files of wasm-encoder 0.254.2, from the same repository";
const YARA_X: &str = "LICENSE of its repository";

/// What the declared licence of a linked crate (name and version) leaves out.
const NOTES: &[(&str, &str)] = &[(
    "regalloc2 0.15.4",
    "The header of its src/lib.rs puts that file under the Mozilla Public License 2.0 \
     (http://mozilla.org/MPL/2.0/). Its source is at \
     https://crates.io/crates/regalloc2/0.15.4, and trueroot does not change it.",
)];

/// One entry of part 1.
struct Project {
    name: String,
    licence: String,
    note: String,
    /// (where the text is from, text)
    texts: Vec<(String, String)>,
}

/// A package of the dependency graph.
#[derive(Clone)]
struct Package {
    name: String,
    version: String,
    licence: String,
    dir: PathBuf,
}

pub fn run(root: &Path, check: bool) -> Result<ExitCode> {
    let packages = packages(root)?;
    let mut projects = crates(&packages, NO_LICENCE_FILE, &root.join(KEPT))?;
    add_notes(&mut projects, NOTES)?;
    let crate_count = projects.len();
    let others = others(root, &packages)?;
    let text = render(&projects, &others);
    projects.extend(others);
    let path = root.join(FILE);
    let summary = format!(
        "{crate_count} crates, {} other projects",
        projects.len() - crate_count
    );
    if !check {
        fs::write(&path, &text).with_context(|| format!("writing {}", path.display()))?;
        println!("licences: wrote {FILE} ({summary})");
        return Ok(ExitCode::SUCCESS);
    }
    let have = fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    if let Some(diff) = first_difference(&have, &text) {
        eprintln!("licences-check: {FILE} is stale; run `cargo xtask licences`\n{diff}");
        return Ok(ExitCode::FAILURE);
    }
    println!("licences-check: ok ({summary})");
    Ok(ExitCode::SUCCESS)
}

/// The first line that differs, for the error message.
fn first_difference(have: &str, want: &str) -> Option<String> {
    if have == want {
        return None;
    }
    let (mut h, mut w) = (have.lines(), want.lines());
    for n in 1.. {
        match (h.next(), w.next()) {
            (None, None) => break,
            (a, b) if a == b => {}
            (a, b) => {
                let end = "<end of file>";
                return Some(format!(
                    "line {n} is:        {}\nit should be: {}",
                    a.unwrap_or(end),
                    b.unwrap_or(end)
                ));
            }
        }
    }
    Some("only the line ends differ".into())
}

/// Every third-party package that `cargo xtask dist` links into `trueroot`,
/// for either target, or into its eBPF object: the normal dependencies, as
/// cargo resolves them with the default features.
fn packages(root: &Path) -> Result<Vec<Package>> {
    let mut linked = BTreeSet::new();
    let mut graphs: Vec<(&str, &str)> = TARGETS.iter().map(|&t| ("trueroot", t)).collect();
    graphs.push(("trueroot-ebpf", "all"));
    for (package, target) in graphs {
        let tree = cargo(
            root,
            &[
                "tree", "--locked", "-p", package, "-e", "normal", "--target", target, "--prefix",
                "none", "--format", "{p}",
            ],
        )?;
        linked.extend(tree_packages(&tree)?);
    }
    let meta = cargo(root, &["metadata", "--locked", "--format-version", "1"])?;
    let meta: Value = serde_json::from_str(&meta).context("parsing cargo metadata")?;
    find_packages(&meta, &linked)
}

/// (name, version) of each line of `cargo tree --prefix none --format {p}`.
fn tree_packages(tree: &str) -> Result<BTreeSet<(String, String)>> {
    tree.lines()
        .filter(|l| !l.is_empty())
        .map(|l| {
            let mut words = l.split(' ');
            match (words.next(), words.next().and_then(|v| v.strip_prefix('v'))) {
                (Some(n), Some(v)) => Ok((n.to_owned(), v.to_owned())),
                _ => bail!("cannot read this line of cargo tree: {l:?}"),
            }
        })
        .collect()
}

/// The `linked` packages in `cargo metadata`, without the workspace's own.
fn find_packages(meta: &Value, linked: &BTreeSet<(String, String)>) -> Result<Vec<Package>> {
    let mut out = Vec::new();
    for (name, version) in linked {
        let found: Vec<&Value> = meta["packages"]
            .as_array()
            .context("cargo metadata has no packages")?
            .iter()
            .filter(|p| p["name"] == **name && p["version"] == **version)
            .collect();
        let [p] = found[..] else {
            bail!("cargo metadata has {} of {name} {version}", found.len());
        };
        if p["source"].is_null() {
            continue;
        }
        let manifest = p["manifest_path"].as_str().context("no manifest_path")?;
        out.push(Package {
            name: name.clone(),
            version: version.clone(),
            licence: p["license"].as_str().unwrap_or("not declared").to_owned(),
            dir: Path::new(manifest)
                .parent()
                .context("no crate directory")?
                .to_owned(),
        });
    }
    Ok(out)
}

/// An entry for each package, with its own licence files or, if it has none
/// at its root, the text `table` names. Every fault is reported at once.
fn crates(
    packages: &[Package],
    table: &[(&str, &str, Covered, &str)],
    kept: &Path,
) -> Result<Vec<Project>> {
    let mut faults = Vec::new();
    let mut out = Vec::new();
    for (name, version, ..) in table {
        if !packages
            .iter()
            .any(|p| p.name == *name && p.version == *version)
        {
            faults.push(format!(
                "NO_LICENCE_FILE has {name} {version}, which is not linked"
            ));
        }
    }
    for p in packages {
        let mut texts = licence_files(&p.dir)?;
        let at_root = texts.iter().any(|(path, _)| !path.contains('/'));
        let entry = table
            .iter()
            .find(|(n, v, ..)| *n == p.name && *v == p.version);
        let mut note = String::new();
        match (at_root, entry) {
            (true, None) => {}
            (true, Some(_)) => faults.push(format!(
                "NO_LICENCE_FILE has {} {}, which ships a licence file",
                p.name, p.version
            )),
            (false, None) => faults.push(format!(
                "{} {} ({}) ships no licence file: find its text and add it to NO_LICENCE_FILE",
                p.name, p.version, p.licence
            )),
            (false, Some((.., covered, why))) => {
                note = format!("The crate ships no licence file: {why}.");
                match covered {
                    Kept(file) => texts.push(read(kept, file)?),
                    By(name, version) => {
                        let by = packages
                            .iter()
                            .find(|p| p.name == *name && p.version == *version);
                        let found = by.map(|p| licence_files(&p.dir)).transpose()?;
                        match found {
                            Some(t) if !t.is_empty() => texts.extend(t),
                            _ => faults.push(format!(
                                "{}: no text from {name} {version}, which NO_LICENCE_FILE names",
                                p.name
                            )),
                        }
                    }
                }
            }
        }
        out.push(Project {
            name: format!("{} {}", p.name, p.version),
            licence: p.licence.clone(),
            note,
            texts,
        });
    }
    ensure!(faults.is_empty(), "{}", faults.join("\n"));
    Ok(out)
}

/// Puts each note on its entry. One that fits no entry is an error, so that
/// an update of the crate is looked at again.
fn add_notes(projects: &mut [Project], notes: &[(&str, &str)]) -> Result<()> {
    for (name, note) in notes {
        let p = projects
            .iter_mut()
            .find(|p| p.name == *name)
            .with_context(|| format!("NOTES has {name}, which is not linked"))?;
        ensure!(p.note.is_empty(), "{name} already has a note: {}", p.note);
        p.note = (*note).to_owned();
    }
    Ok(())
}

/// The linked code that is not one of our crates. Checked against the source
/// file names in the debug info of `trueroot.unstripped`: libc, start-up code
/// and unwinder are zig's, not the Rust toolchain's copies.
fn others(root: &Path, packages: &[Package]) -> Result<Vec<Project>> {
    let dir_of = |name: &str| {
        let found: Vec<&Package> = packages.iter().filter(|p| p.name == name).collect();
        match found[..] {
            [p] => Ok(p.dir.clone()),
            _ => bail!("{} versions of {name} are linked, expected 1", found.len()),
        }
    };
    let mut out = Vec::new();

    let jemalloc = dir_of("tikv-jemalloc-sys")?.join("jemalloc");
    out.push(Project {
        name: "jemalloc".into(),
        licence: "BSD-2-Clause".into(),
        note: "The memory allocator, built from the C source in tikv-jemalloc-sys.".into(),
        texts: vec![read(&jemalloc, "COPYING")?],
    });

    let sqlite = dir_of("libsqlite3-sys")?.join("sqlite3/sqlite3.c");
    let source = fs::read_to_string(&sqlite).with_context(|| sqlite.display().to_string())?;
    let version = source
        .lines()
        .find_map(|l| l.strip_prefix("#define SQLITE_VERSION "))
        .context("sqlite3.c has no SQLITE_VERSION")?;
    let blessing = comments(&source)
        .find(|c| c.contains("disclaims copyright"))
        .context("sqlite3.c has no public-domain notice")?;
    out.push(Project {
        name: format!("SQLite {}", version.trim().trim_matches('"')),
        licence: "public domain".into(),
        note: "Built from the C source in libsqlite3-sys. Its authors disclaim copyright, so \
               it has no licence; this is the notice in its source."
            .into(),
        texts: vec![("sqlite3.c".into(), blessing)],
    });

    out.extend(rust_std()?);
    out.extend(zig(root)?);
    Ok(out)
}

/// The Rust standard library, and the crates.io crates built into it.
fn rust_std() -> Result<Vec<Project>> {
    let sysroot = PathBuf::from(output(Command::new("rustc").args(["--print", "sysroot"]))?.trim());
    let version = output(Command::new("rustc").arg("--version"))?;
    let version = version.split(' ').nth(1).context("rustc --version")?;

    let doc = sysroot.join("share/doc/rust");
    let html = fs::read_to_string(doc.join("COPYRIGHT-library.html"))
        .context("the Rust toolchain has no COPYRIGHT-library.html")?;
    let mut texts = vec![("COPYRIGHT-library.html".into(), in_tree_notices(&html)?)];
    for spdx in ["MIT", "Apache-2.0", "LLVM-exception", "Unicode-3.0"] {
        texts.push(read(&doc.join("licenses"), &format!("{spdx}.txt"))?);
    }
    let library = sysroot.join("lib/rustlib/src/rust/library");
    texts.extend(
        licence_files(&library)?
            .into_iter()
            .filter(|(path, _)| !path.starts_with("vendor/")),
    );
    let mut out = vec![Project {
        name: format!("Rust standard library {version}"),
        licence: "MIT OR Apache-2.0, with parts under other licences".into(),
        note: "The eBPF object has the `core` and `compiler_builtins` of a nightly toolchain, \
               under the same terms."
            .into(),
        texts,
    }];

    // The toolchain has a library file for each crate that std is built from.
    let mut built = BTreeSet::new();
    for target in TARGETS {
        let dir = sysroot.join("lib/rustlib").join(target).join("lib");
        for name in file_names(&dir)? {
            if let Some(name) = rlib_crate(&name) {
                built.insert(name.to_owned());
            }
        }
    }
    let vendor = library.join("vendor");
    let mut vendored = BTreeSet::new();
    for krate in file_names(&vendor)? {
        // The version starts at the first `-` that a digit follows.
        let Some(at) = krate
            .match_indices('-')
            .map(|(i, _)| i)
            .find(|i| krate[i + 1..].starts_with(|c: char| c.is_ascii_digit()))
        else {
            bail!("no version in {krate}");
        };
        let (name, version) = (&krate[..at], &krate[at + 1..]);
        // Both versions, if there are two: the library file does not say which.
        let lib_name = name.replace('-', "_");
        if !built.contains(&lib_name) {
            continue;
        }
        vendored.insert(lib_name);
        let dir = vendor.join(&krate);
        let manifest: toml::Table =
            toml::from_str(&fs::read_to_string(dir.join("Cargo.toml"))?).context(krate.clone())?;
        let texts = licence_files(&dir)?;
        ensure!(!texts.is_empty(), "{krate}, in std, ships no licence file");
        out.push(Project {
            name: format!("{name} {version}, in the Rust standard library"),
            licence: manifest["package"]
                .get("license")
                .and_then(toml::Value::as_str)
                .unwrap_or("not declared")
                .to_owned(),
            note: String::new(),
            texts,
        });
    }
    // The rest must be std's own crates, which the first entry covers.
    for name in built.difference(&vendored) {
        let dir = library.join(name.replace('_', "-"));
        ensure!(
            dir.is_dir() || library.join(name).is_dir(),
            "{name}, in std, is neither in {} nor in its vendor directory",
            library.display()
        );
    }
    Ok(out)
}

/// The crate in the library file `lib<crate>-<hash>.rlib`.
fn rlib_crate(file: &str) -> Option<&str> {
    let name = file.strip_prefix("lib")?.strip_suffix(".rlib")?;
    Some(name.rsplit_once('-')?.0)
}

/// What the section "In-tree files" of the toolchain's
/// COPYRIGHT-library.html says, as text.
fn in_tree_notices(html: &str) -> Result<String> {
    let start = html.rfind("In-tree files</h2>");
    let end = html.rfind("Out-of-tree dependencies</h2>");
    let (Some(start), Some(end)) = (start, end) else {
        bail!("COPYRIGHT-library.html has no \"In-tree files\" section");
    };
    let section = html.get(start..end).context("sections out of order")?;
    let mut text = String::new();
    for part in section.split('<') {
        text.push_str(part.split_once('>').map_or(part, |(_tag, text)| text));
    }
    ensure!(!text.contains('&'), "an HTML entity in: {text}");
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    Ok(lines.join("\n"))
}

/// What zig links into a static musl binary: its libc (musl, with some
/// functions rewritten in zig), compiler runtime and unwinder.
fn zig(root: &Path) -> Result<Vec<Project>> {
    let version = output(Command::new("zig").arg("version"))?;
    let version = version.trim();
    let env = output(Command::new("zig").arg("env"))?;
    let lib = env
        .lines()
        .find_map(|l| l.trim().strip_prefix(".lib_dir = \"")?.strip_suffix("\","))
        .context("`zig env` has no lib_dir")?;
    let lib = Path::new(lib);

    // COPYRIGHT sends the reader to the source files for some licence texts.
    let musl = lib.join("libc/musl");
    let mut texts = vec![read(&musl, "COPYRIGHT")?];
    let mut notices = BTreeMap::new();
    for part in ["src", "crt", "arch/x86_64", "arch/aarch64", "arch/generic"] {
        for path in files(&musl.join(part))? {
            let source = String::from_utf8_lossy(&fs::read(&path)?).into_owned();
            let path = path.strip_prefix(&musl)?.display().to_string();
            for notice in comments(&source).filter(|c| c.to_lowercase().contains("copyright")) {
                notices.entry(notice).or_insert_with(|| path.clone());
            }
        }
    }
    ensure!(!notices.is_empty(), "no notices in the musl sources");
    let mut by_path: Vec<(String, String)> = notices.into_iter().map(|(n, p)| (p, n)).collect();
    by_path.sort();
    let mut all = String::new();
    for (path, notice) in &by_path {
        write!(all, "{path}:\n{notice}\n\n")?;
    }
    texts.push(("notices in the source files".into(), tidy(&all)));

    let from = format!("From zig {version}, the C compiler and linker of the static build");
    Ok(vec![
        Project {
            name: format!("musl libc, in zig {version}"),
            licence: "MIT, with parts under other permissive licences".into(),
            note: format!("{from}."),
            texts,
        },
        Project {
            name: format!("zig {version}: compiler runtime and parts of libc"),
            licence: "MIT".into(),
            note: format!("{from}."),
            texts: vec![read(&root.join(KEPT), "zig.txt")?],
        },
        Project {
            name: format!("LLVM libunwind, in zig {version}"),
            licence: "Apache-2.0 WITH LLVM-exception".into(),
            note: format!("{from}."),
            texts: vec![read(&lib.join("libunwind"), "LICENSE.TXT")?],
        },
    ])
}

/// The file: the list of projects, then each different text once.
fn render(crates: &[Project], others: &[Project]) -> String {
    let mut numbers: BTreeMap<&str, usize> = BTreeMap::new();
    let mut texts: Vec<(&str, Vec<String>)> = Vec::new();
    let mut list = String::new();
    for (title, projects) in [("Crates", crates), ("Other projects", others)] {
        let _ = write!(list, "\n{title}\n{}\n\n", "-".repeat(title.len()));
        for p in projects {
            let mut used = Vec::new();
            for (path, text) in &p.texts {
                let n = *numbers.entry(text).or_insert_with(|| {
                    texts.push((text, Vec::new()));
                    texts.len()
                });
                texts[n - 1].1.push(format!("{}: {path}", p.name));
                if !used.contains(&n) {
                    used.push(n);
                }
            }
            let used: Vec<String> = used.iter().map(usize::to_string).collect();
            let _ = writeln!(list, "{}\n    {}", p.name, p.licence);
            if !p.note.is_empty() {
                let _ = writeln!(list, "    {}", p.note);
            }
            let _ = writeln!(list, "    texts: {}", used.join(", "));
        }
    }
    let rule = "=".repeat(78);
    let mut out = format!("{INTRO}\n{rule}\nPart 1: projects\n{rule}\n{list}");
    let _ = write!(out, "\n{rule}\nPart 2: texts\n{rule}\n");
    for (i, (text, sources)) in texts.iter().enumerate() {
        let _ = write!(out, "\n{rule}\nText {}, from:\n", i + 1);
        for s in sources {
            let _ = writeln!(out, "  {s}");
        }
        let _ = write!(out, "{rule}\n\n{text}\n");
    }
    out
}

/// The licence files under `dir`, at any depth, as (path, text).
fn licence_files(dir: &Path) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for path in files(dir)? {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let lower = name.to_lowercase();
        let named = ["licen", "unlicen", "copying", "copyright", "notice"]
            .iter()
            .any(|p| lower.starts_with(p));
        // `copying.rs` is a copying garbage collector.
        if named && path.extension() != Some(OsStr::new("rs")) {
            let rel = path.strip_prefix(dir)?.display().to_string();
            out.push(read(dir, &rel)?);
        }
    }
    Ok(out)
}

/// `dir`/`name` as (name, text); an empty file is an error.
fn read(dir: &Path, name: &str) -> Result<(String, String)> {
    let path = dir.join(name);
    let text = fs::read_to_string(&path).with_context(|| path.display().to_string())?;
    let text = tidy(&text);
    ensure!(!text.is_empty(), "{} is empty", path.display());
    Ok((name.to_owned(), text))
}

/// `text` without the white space at the end of its lines and the blank
/// lines around it, so that copies that differ only there are one text.
fn tidy(text: &str) -> String {
    let lines: Vec<&str> = text.lines().map(str::trim_end).collect();
    lines.join("\n").trim_matches('\n').to_owned()
}

/// The `/* ... */` comments of a C or assembly file.
fn comments(source: &str) -> impl Iterator<Item = String> + '_ {
    source.split("/*").skip(1).map(|c| {
        let body = c.split_once("*/").map_or(c, |(body, _)| body);
        tidy(&format!("/*{body}*/"))
    })
}

/// Every file under `dir`, sorted.
fn files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for name in file_names(dir)? {
        let path = dir.join(name);
        if path.is_dir() {
            out.extend(files(&path)?);
        } else {
            out.push(path);
        }
    }
    Ok(out)
}

/// The names in `dir`, sorted.
fn file_names(dir: &Path) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).with_context(|| dir.display().to_string())? {
        out.push(entry?.file_name().to_string_lossy().into_owned());
    }
    out.sort();
    Ok(out)
}

fn cargo(root: &Path, args: &[&str]) -> Result<String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    output(Command::new(cargo).args(args).current_dir(root))
}

fn output(cmd: &mut Command) -> Result<String> {
    let out = cmd
        .stderr(Stdio::inherit())
        .output()
        .with_context(|| format!("running {cmd:?} (use `nix develop`)"))?;
    ensure!(out.status.success(), "{cmd:?} failed: {}", out.status);
    String::from_utf8(out.stdout).with_context(|| format!("the output of {cmd:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A crate `name` 1.0.0 with these files.
    fn package(root: &Path, name: &str, files: &[(&str, &str)]) -> Package {
        let dir = root.join(name);
        fs::create_dir_all(&dir).unwrap();
        for (path, text) in files {
            let path = dir.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        Package {
            name: name.into(),
            version: "1.0.0".into(),
            licence: "MIT".into(),
            dir,
        }
    }

    /// The message of `crates` for these packages, or "" when it passes.
    fn fault(packages: &[Package], table: &[(&str, &str, Covered, &str)]) -> String {
        crates(packages, table, Path::new("/nonexistent"))
            .err()
            .map_or(String::new(), |e| format!("{e:#}"))
    }

    #[test]
    fn licence_files_are_found_at_any_depth() {
        let d = tempfile::tempdir().unwrap();
        let p = package(
            d.path(),
            "a",
            &[
                ("LICENSE-MIT", "Copyright A  \r\n\r\ntext\r\n\r\n"),
                ("src/tables/LICENSE-UNICODE", "Unicode"),
                ("src/gc/copying.rs", "code"),
                ("README.md", "readme"),
            ],
        );
        let want = [
            ("LICENSE-MIT", "Copyright A\n\ntext"),
            ("src/tables/LICENSE-UNICODE", "Unicode"),
        ]
        .map(|(p, t)| (p.to_owned(), t.to_owned()));
        assert_eq!(licence_files(&p.dir).unwrap(), want);
    }

    /// A licence file of code bundled deeper in the crate is not the crate's.
    #[test]
    fn a_crate_without_a_licence_file_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let p = package(d.path(), "a", &[("src/b/LICENSE", "b's")]);
        assert!(fault(&[p], &[]).contains("a 1.0.0 (MIT) ships no licence file"));
    }

    #[test]
    fn the_table_covers_a_crate_and_must_fit_the_graph() {
        let d = tempfile::tempdir().unwrap();
        let a = package(d.path(), "a", &[("src/lib.rs", "")]);
        let b = package(d.path(), "b", &[("LICENSE", "b's")]);
        let table = || [("a", "1.0.0", By("b", "1.0.0"), "same repository")];
        let both = [a.clone(), b.clone()];
        let out = crates(&both, &table(), d.path()).unwrap();
        assert_eq!(out[0].texts, out[1].texts);
        assert!(out[0].note.contains("same repository"));

        assert!(fault(std::slice::from_ref(&a), &table()).contains("no text from b 1.0.0"));
        assert!(fault(std::slice::from_ref(&b), &table()).contains("a 1.0.0, which is not linked"));
        let updated = Package {
            version: "1.0.1".into(),
            ..a
        };
        assert!(fault(&[updated, b.clone()], &table()).contains("a 1.0.1 (MIT) ships no"));
        let needless = [("b", "1.0.0", By("b", "1.0.0"), "")];
        assert!(fault(&[b], &needless).contains("b 1.0.0, which ships a licence file"));
    }

    #[test]
    fn a_note_needs_its_crate() {
        let d = tempfile::tempdir().unwrap();
        let a = package(d.path(), "a", &[("LICENSE", "a's")]);
        let mut out = crates(&[a], &[], d.path()).unwrap();
        add_notes(&mut out, &[("a 1.0.0", "One file is under B.")]).unwrap();
        assert_eq!(out[0].note, "One file is under B.");
        let e = add_notes(&mut out, &[("a 1.0.1", "")]).unwrap_err();
        assert!(e.to_string().contains("a 1.0.1, which is not linked"));
    }

    #[test]
    fn an_empty_licence_file_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let p = package(d.path(), "a", &[("LICENSE", "\n")]);
        assert!(fault(&[p], &[]).contains("is empty"));
    }

    #[test]
    fn a_text_is_written_once_and_names_every_project() {
        let project = |name: &str, texts: &[&str]| Project {
            name: name.into(),
            licence: "MIT".into(),
            note: String::new(),
            texts: texts
                .iter()
                .map(|t| ("LICENSE".to_owned(), (*t).to_owned()))
                .collect(),
        };
        let out = render(
            &[
                project("a 1", &["one text"]),
                project("b 2", &["other", "one text"]),
            ],
            &[],
        );
        assert_eq!(out.matches("one text").count(), 1, "{out}");
        assert!(out.contains("Text 1, from:\n  a 1: LICENSE\n  b 2: LICENSE\n"));
        assert!(out.contains("b 2\n    MIT\n    texts: 2, 1\n"));
    }

    #[test]
    fn the_first_difference_is_named() {
        assert_eq!(first_difference("a\nb\n", "a\nb\n"), None);
        let d = first_difference("a\nc\n", "a\nb\nc\n").unwrap();
        assert!(d.contains("line 2 is:        c\nit should be: b"), "{d}");
        let d = first_difference("a\n", "a\nb\n").unwrap();
        assert!(d.contains("line 2 is:        <end of file>"), "{d}");
        assert!(first_difference("a", "a\n").is_some());
    }

    #[test]
    fn cargo_tree_lines_are_read() {
        let tree = "a v1.0.0 (/src/a)\nb v2.0.0+c-1 (proc-macro)\na v1.0.0 (*)\n\n";
        let got = tree_packages(tree).unwrap();
        let want = [("a", "1.0.0"), ("b", "2.0.0+c-1")];
        assert!(got.iter().map(|(n, v)| (n.as_str(), v.as_str())).eq(want));
        assert!(tree_packages("a 1.0.0\n").is_err());
    }

    #[test]
    fn a_library_file_names_its_crate() {
        assert_eq!(rlib_crate("liblibc-0123abcd.rlib"), Some("libc"));
        assert_eq!(rlib_crate("libcfg_if-0123abcd.rlib"), Some("cfg_if"));
        assert_eq!(rlib_crate("libstd-0123abcd.so"), None);
    }

    #[test]
    fn comments_are_split_from_code() {
        let got: Vec<String> = comments("/* one */ int a; /*\n * two  \n */\n// three\n").collect();
        assert_eq!(got, ["/* one */", "/*\n * two\n */"]);
    }

    #[test]
    fn the_in_tree_section_becomes_text() {
        let html = "<li><a href=\"#x\">In-tree files</a></li>\n<h2 id=\"x\">In-tree files</h2>\n\
                    <p><b>License:</b> MIT</p>\n\n<h2>Out-of-tree dependencies</h2>\n<p>rest</p>";
        assert_eq!(
            in_tree_notices(html).unwrap(),
            "In-tree files\nLicense: MIT"
        );
        assert!(in_tree_notices("<h2>Other</h2>").is_err());
    }
}
