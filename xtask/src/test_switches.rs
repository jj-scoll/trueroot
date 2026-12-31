//! The daemon's hidden `--test-*` switches exist only in a build with the
//! `vm-tests` feature (the VM test build). `cargo xtask dist` checks that
//! the binary it built names none of them; `cargo xtask test-switch-check
//! <binary>` runs the same check on any binary.

use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context, Result};

/// The long names of the switches (`trueroot daemon --<name>`). A unit test
/// holds this list to the `Daemon` fields of `crates/trueroot/src/main.rs`,
/// so a switch added there and not here fails `cargo test`.
pub const SWITCHES: &[&str] = &[
    "test-reject-program",
    "test-pause-consumer-ms",
    "test-pause-decoder-ms",
    "test-hang-main-loop-after-s",
    "test-slow-attach-ms",
    "test-blind-exec",
    "test-no-fork-program",
    "test-no-exec-program",
    "test-no-inherit-program",
    "test-alloc-balloon",
    "test-sigma-delay-ms",
    "test-av-crash-marker",
    "test-unresolve-offset",
    "test-withhold-page-offset",
    "test-corrupt-page-offset",
    "test-affected-kernel",
    "test-boot-id",
    "test-extra-bprm",
    "test-integrity-root",
];

/// The switches whose name occurs anywhere in `bin`, in [`SWITCHES`] order.
/// One pass: every name starts with `test-`.
pub fn found(bin: &[u8]) -> Vec<&'static str> {
    let mut hit = [false; SWITCHES.len()];
    for (i, w) in bin.windows(5).enumerate() {
        if w != b"test-" {
            continue;
        }
        for (k, s) in SWITCHES.iter().enumerate() {
            hit[k] |= bin[i..].starts_with(s.as_bytes());
        }
    }
    SWITCHES
        .iter()
        .zip(hit)
        .filter_map(|(s, h)| h.then_some(*s))
        .collect()
}

/// Fails, listing them, if the binary at `path` names any switch.
pub fn check(path: &Path) -> Result<()> {
    let bin = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let hits = found(&bin);
    if !hits.is_empty() {
        anyhow::bail!(
            "{} names {} of {} test switches, so it was built with the `vm-tests` feature or a switch is not gated by it: {}",
            path.display(),
            hits.len(),
            SWITCHES.len(),
            hits.join(", ")
        );
    }
    println!(
        "xtask: {} names none of the {} test switches",
        path.display(),
        SWITCHES.len()
    );
    Ok(())
}

pub fn run(path: &Path) -> Result<ExitCode> {
    check(path)?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One field of `main.rs` that is a switch: its long name, and whether a
    /// `#[cfg(feature = "vm-tests")]` sits among its attributes.
    struct Field {
        long: String,
        gated: bool,
    }

    /// Fields whose `#[arg(...)]` says `hide = true`, or whose name starts
    /// with `test_`. Only the switches are hidden `#[arg]`s today; a hidden
    /// subcommand is a `#[command]` and is not matched.
    fn switch_fields(src: &str) -> Vec<Field> {
        let mut out = Vec::new();
        let (mut hidden, mut gated) = (false, false);
        for line in src.lines().map(str::trim) {
            if line.starts_with("///") || line.starts_with("//") {
                continue;
            }
            if line.starts_with("#[") {
                hidden |= line.starts_with("#[arg(") && line.contains("hide = true");
                gated |= line == "#[cfg(feature = \"vm-tests\")]";
                continue;
            }
            let field = line
                .split_once(": ")
                .filter(|(name, _)| name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
            if let Some((name, _)) = field
                && (hidden || name.starts_with("test_"))
            {
                out.push(Field {
                    long: name.replace('_', "-"),
                    gated,
                });
            }
            (hidden, gated) = (false, false);
        }
        out
    }

    fn main_rs() -> String {
        let path = crate::workspace_root().join("crates/trueroot/src/main.rs");
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    #[test]
    fn list_matches_the_daemon_switches() {
        let fields = switch_fields(&main_rs());
        let mut got: Vec<&str> = fields.iter().map(|f| f.long.as_str()).collect();
        let mut want = SWITCHES.to_vec();
        got.sort_unstable();
        want.sort_unstable();
        assert_eq!(
            got, want,
            "SWITCHES must list every hidden or test_* field of main.rs"
        );
    }

    #[test]
    fn every_switch_is_gated_by_vm_tests() {
        let ungated: Vec<String> = switch_fields(&main_rs())
            .into_iter()
            .filter(|f| !f.gated)
            .map(|f| f.long)
            .collect();
        assert!(
            ungated.is_empty(),
            "not under #[cfg(feature = \"vm-tests\")]: {ungated:?}"
        );
    }

    #[test]
    fn parser_reads_attributes_and_skips_other_fields() {
        let src = r#"
            #[arg(long, default_value = config::DEFAULT_PATH)]
            config: PathBuf,
            /// doc
            #[cfg(feature = "vm-tests")]
            #[arg(long, hide = true)]
            test_a: bool,
            #[arg(long, hide = true, value_name = "X")]
            other_hidden: Option<String>,
            #[arg(long)]
            test_b: u64,
            reject_program: test_reject_program,
            test_c,
        "#;
        let got: Vec<(String, bool)> = switch_fields(src)
            .into_iter()
            .map(|f| (f.long, f.gated))
            .collect();
        assert_eq!(
            got,
            [
                ("test-a".to_owned(), true),
                ("other-hidden".to_owned(), false),
                ("test-b".to_owned(), false),
            ]
        );
    }

    #[test]
    fn found_lists_names_present_in_the_bytes() {
        let bin = b"\0\x7fELF..test-blind-exec\0--test-boot-id=..test-boot\0";
        assert_eq!(found(bin), ["test-blind-exec", "test-boot-id"]);
        assert!(found(b"test-\0reject-program").is_empty());
    }
}
