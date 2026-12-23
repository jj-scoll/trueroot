//! `cargo xtask size`: SQLite's share of the dist `trueroot` binary
//! (K-STORE-3). The shipped ELF is fully stripped, so the symbols are read
//! from `trueroot.unstripped`, which `cargo xtask dist` links alongside it
//! from the same objects with stripping off.

use std::fs;
use std::process::ExitCode;

use anyhow::{Context, Result};
use object::{Object, ObjectSymbol, SymbolKind};

use crate::{dist, workspace_root};

/// K-STORE-3's "3 MB", read as decimal megabytes.
pub const SQLITE_LIMIT_BYTES: u64 = 3_000_000;

/// One ELF symbol, in symbol-table order.
pub struct Sym {
    pub name: String,
    pub size: u64,
    /// An `STT_FILE` symbol.
    pub file: bool,
    pub local: bool,
}

pub struct Attribution {
    pub sqlite_bytes: u64,
    /// How many symbols were counted.
    pub symbols: usize,
    pub file_symbol_found: bool,
}

/// Counts local symbols that follow the `sqlite3.c` `FILE` symbol up to the
/// next `FILE` symbol, plus global symbols whose name starts with `sqlite3`.
pub fn attribute(syms: &[Sym]) -> Attribution {
    let mut a = Attribution {
        sqlite_bytes: 0,
        symbols: 0,
        file_symbol_found: false,
    };
    let mut in_sqlite = false;
    for s in syms {
        if s.file {
            in_sqlite = s.name.rsplit('/').next() == Some("sqlite3.c");
            a.file_symbol_found |= in_sqlite;
            continue;
        }
        let counted = if s.local {
            in_sqlite
        } else {
            s.name.starts_with("sqlite3")
        };
        if counted {
            a.sqlite_bytes += s.size;
            a.symbols += 1;
        }
    }
    a
}

pub fn report(target: &str, total: u64, a: &Attribution, profile: &str) -> String {
    let verdict = if a.sqlite_bytes > SQLITE_LIMIT_BYTES {
        "over"
    } else {
        "under"
    };
    format!(
        "{target}\n\
         \x20 trueroot binary: {total} bytes\n\
         \x20 SQLite: {} bytes in {} symbols, {verdict} the K-STORE-3 limit of {SQLITE_LIMIT_BYTES} bytes\n\
         \x20 method: SQLite bytes = sum of ELF symbol sizes under the `sqlite3.c` file symbol plus global `sqlite3*` symbols, read from the unstripped twin of the shipped link; a lower bound (unsymbolised data and padding are not counted)\n\
         \x20 [profile.release]: {profile}\n",
        a.sqlite_bytes, a.symbols,
    )
}

/// The lines of a `[profile.release]` table, or `none (cargo defaults)`.
pub fn release_profile(cargo_toml: &str) -> String {
    let lines: Vec<&str> = cargo_toml
        .lines()
        .map(str::trim)
        .skip_while(|l| *l != "[profile.release]")
        .skip(1)
        .take_while(|l| !l.starts_with('['))
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        "none (cargo defaults)".into()
    } else {
        lines.join("; ")
    }
}

pub fn symbols(data: &[u8]) -> Result<Vec<Sym>> {
    let elf = object::File::parse(data).context("parsing the ELF")?;
    Ok(elf
        .symbols()
        .map(|s| Sym {
            name: s.name().unwrap_or_default().to_owned(),
            size: s.size(),
            file: s.kind() == SymbolKind::File,
            local: s.is_local(),
        })
        .collect())
}

/// Reports one target, or every [`dist::TARGETS`]. Above the limit is exit 0
/// (K-STORE-3 says "look again"); no attributable symbol is an error, because
/// no number is better than a wrong one.
pub fn run(target: Option<&str>) -> Result<ExitCode> {
    let root = workspace_root();
    let profile = release_profile(
        &fs::read_to_string(root.join("Cargo.toml")).context("reading the workspace Cargo.toml")?,
    );
    let targets: Vec<&str> = match target {
        Some(t) => vec![dist::target(t)?],
        None => dist::TARGETS.to_vec(),
    };
    let mut code = ExitCode::SUCCESS;
    for t in targets {
        // The total is the shipped file's; the symbols come from its
        // unstripped twin, the same link with stripping off.
        let release = root.join("target").join(t).join("release");
        let read = |name: &str| {
            let path = release.join(name);
            fs::read(&path).with_context(|| {
                format!(
                    "reading {}; run `cargo xtask dist --target {t}` first",
                    path.display()
                )
            })
        };
        let total = read("trueroot")?.len() as u64;
        let path = release.join(dist::UNSTRIPPED);
        let data = read(dist::UNSTRIPPED)?;
        let a = attribute(&symbols(&data).with_context(|| path.display().to_string())?);
        if !a.file_symbol_found || a.symbols == 0 {
            eprintln!(
                "xtask: {t}: {} ({} bytes) has no SQLite symbols to sum (sqlite3.c file symbol found: {}, symbols counted: {}); is the binary stripped? No SQLite figure is reported",
                path.display(),
                data.len(),
                a.file_symbol_found,
                a.symbols
            );
            code = ExitCode::FAILURE;
            continue;
        }
        print!("{}", report(t, total, &a, &profile));
        if a.sqlite_bytes > SQLITE_LIMIT_BYTES && std::env::var_os("GITHUB_ACTIONS").is_some() {
            println!(
                "::warning title=K-STORE-3::SQLite is {} bytes of the {t} binary, over {SQLITE_LIMIT_BYTES}",
                a.sqlite_bytes
            );
        }
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str) -> Sym {
        Sym {
            name: name.into(),
            size: 0,
            file: true,
            local: true,
        }
    }

    fn local(name: &str, size: u64) -> Sym {
        Sym {
            name: name.into(),
            size,
            file: false,
            local: true,
        }
    }

    fn global(name: &str, size: u64) -> Sym {
        Sym {
            name: name.into(),
            size,
            file: false,
            local: false,
        }
    }

    fn locals() -> Vec<Sym> {
        vec![
            file("a.c"),
            local("f", 10),
            file("sqlite3.c"),
            local("pagerStress", 100),
            local("yy_reduce", 50),
            file("b.c"),
            local("g", 7),
        ]
    }

    #[test]
    fn locals_under_the_sqlite_file_symbol_are_counted() {
        let a = attribute(&locals());
        assert_eq!(a.sqlite_bytes, 150);
        assert_eq!(a.symbols, 2);
        assert!(a.file_symbol_found);
    }

    #[test]
    fn global_sqlite3_symbols_are_counted_once() {
        let mut syms = locals();
        syms.extend([
            global("sqlite3_open", 20),
            global("sqlite3VdbeExec", 30),
            global("main", 5),
        ]);
        let a = attribute(&syms);
        assert_eq!(a.sqlite_bytes, 200);
        assert_eq!(a.symbols, 4);
    }

    #[test]
    fn missing_file_symbol_is_reported() {
        let a = attribute(&[global("sqlite3_open", 20), global("main", 5)]);
        assert!(!a.file_symbol_found);
    }

    #[test]
    fn report_states_method_limit_and_verdict() {
        let under = Attribution {
            sqlite_bytes: 1_234_567,
            symbols: 2100,
            file_symbol_found: true,
        };
        let text = report(
            "x86_64-unknown-linux-musl",
            9_876_543,
            &under,
            "none (cargo defaults)",
        );
        for want in [
            "x86_64-unknown-linux-musl",
            "9876543",
            "1234567",
            "3000000",
            "lower bound",
            "ELF symbol sizes",
            "none (cargo defaults)",
            "under the K-STORE-3 limit",
        ] {
            assert!(text.contains(want), "no {want:?} in:\n{text}");
        }
        assert!(!text.contains("over the K-STORE-3 limit"), "{text}");
        let over = Attribution {
            sqlite_bytes: SQLITE_LIMIT_BYTES + 1,
            ..under
        };
        let text = report("t", 9_876_543, &over, "none (cargo defaults)");
        assert!(text.contains("over the K-STORE-3 limit"), "{text}");
        assert!(!text.contains("under the K-STORE-3 limit"), "{text}");
    }

    #[test]
    fn release_profile_reads_the_table_or_says_none() {
        assert_eq!(
            release_profile("[workspace]\nmembers = []\n"),
            "none (cargo defaults)"
        );
        let toml = "[workspace]\n\n[profile.release]\nstrip = true\nlto = \"fat\"\n\n[profile.dev]\nopt-level = 1\n";
        assert_eq!(release_profile(toml), "strip = true; lto = \"fat\"");
    }
}
