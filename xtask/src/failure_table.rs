//! `cargo xtask failure-table-check`: every row of `docs/failure-table.md`
//! must name the VM scenario that proves it (`trueroot-vmtest list`), so a
//! row cannot outlive its test.

use std::path::Path;
use std::process::{Command, ExitCode};

use anyhow::{Context, Result, bail};

/// The table, relative to the workspace root.
pub const DOC: &str = "docs/failure-table.md";

/// The only placeholders a `Test` cell may hold instead of scenario names.
const PENDING: &[&str] = &["pending:W2", "pending:W5"];

/// Conditions that belong to later work packages (quarantine of a killed
/// holder, isolation lease): the only rows that may
/// say `pending:W2` / `pending:W5`.
const PENDING_ROWS: &[&str] = &["Quarantine of a killed holder", "Isolation-lease expiry"];

/// One table row: its `Condition` cell and the entries of its `Test` cell.
struct Row {
    condition: String,
    tests: Vec<String>,
}

/// The cells of a `| a | b |` line, trimmed.
fn cells(line: &str) -> Vec<String> {
    let inner = line.trim().trim_start_matches('|');
    let inner = inner.strip_suffix('|').unwrap_or(inner);
    inner.split('|').map(|c| c.trim().to_owned()).collect()
}

/// The first Markdown table in `md`, which must have `Condition` and `Test`
/// columns and at least one row.
fn rows(md: &str) -> Result<Vec<Row>, Vec<String>> {
    let mut lines = md
        .lines()
        .skip_while(|l| !l.trim_start().starts_with('|'))
        .take_while(|l| l.trim_start().starts_with('|'));
    let Some(header) = lines.next().map(cells) else {
        return Err(vec!["no table found".to_owned()]);
    };
    let col = |name: &str| header.iter().position(|c| c == name);
    let (Some(cond), Some(test)) = (col("Condition"), col("Test")) else {
        return Err(vec![format!(
            "table header {header:?} lacks a Condition or Test column"
        )]);
    };
    let separator = lines.next().map(cells).unwrap_or_default();
    if separator.is_empty()
        || !separator
            .iter()
            .all(|c| !c.is_empty() && c.chars().all(|ch| ch == '-' || ch == ':'))
    {
        return Err(vec![format!(
            "table header is not followed by a |---| line: {separator:?}"
        )]);
    }
    let mut out = Vec::new();
    let mut errors = Vec::new();
    for line in lines {
        let c = cells(line);
        if c.len() != header.len() {
            errors.push(format!(
                "row {line:?}: {} cells, the header has {}",
                c.len(),
                header.len()
            ));
            continue;
        }
        let tests = c[test]
            .split(',')
            .map(|t| t.trim().trim_matches('`').to_owned())
            .collect();
        out.push(Row {
            condition: c[cond].clone(),
            tests,
        });
    }
    if out.is_empty() && errors.is_empty() {
        errors.push("the table has no rows".to_owned());
    }
    if errors.is_empty() {
        Ok(out)
    } else {
        Err(errors)
    }
}

/// Every row's `Test` cell must name only existing scenarios, or be exactly
/// one of [`PENDING`] on a [`PENDING_ROWS`] row. Returns every problem.
pub fn check(md: &str, scenarios: &[String]) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    for row in rows(md)? {
        let cond = &row.condition;
        for t in &row.tests {
            if t.is_empty() {
                errors.push(format!("{cond:?}: empty Test entry"));
            } else if PENDING.contains(&t.as_str()) {
                if !PENDING_ROWS.contains(&cond.as_str()) || row.tests.len() != 1 {
                    errors.push(format!(
                        "{cond:?}: `{t}` is allowed only, alone, on the rows {PENDING_ROWS:?}"
                    ));
                }
            } else if !scenarios.iter().any(|s| s == t) {
                errors.push(format!(
                    "{cond:?}: `{t}` is not a scenario (see `trueroot-vmtest list`)"
                ));
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// `failure table: N rows, T tested, P pending (W2, W5)` for a table that
/// passes [`check`]: a row is pending when its `Test` cell is a placeholder.
pub fn summary(md: &str) -> String {
    let rows = rows(md).unwrap_or_default();
    let mut packages: Vec<&str> = rows
        .iter()
        .filter_map(|r| r.tests.first()?.strip_prefix("pending:"))
        .collect();
    let pending = packages.len();
    packages.sort_unstable();
    packages.dedup();
    let mut line = format!(
        "failure table: {} rows, {} tested, {pending} pending",
        rows.len(),
        rows.len() - pending
    );
    if !packages.is_empty() {
        line.push_str(&format!(" ({})", packages.join(", ")));
    }
    line
}

/// `cargo xtask failure-table-check`: checks [`DOC`] against the names
/// `trueroot-vmtest list` prints.
pub fn run(root: &Path) -> Result<ExitCode> {
    let doc = root.join(DOC);
    let md = std::fs::read_to_string(&doc).with_context(|| format!("reading {}", doc.display()))?;
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let out = Command::new(cargo)
        .current_dir(root)
        .args([
            "run",
            "--quiet",
            "--package",
            "trueroot-vmtest",
            "--",
            "list",
        ])
        .output()
        .context("running `cargo run -p trueroot-vmtest -- list`")?;
    if !out.status.success() {
        bail!(
            "trueroot-vmtest list exited {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let scenarios: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_owned)
        .collect();
    match check(&md, &scenarios) {
        Ok(()) => {
            println!("{}", summary(&md));
            Ok(ExitCode::SUCCESS)
        }
        Err(errors) => {
            for e in &errors {
                eprintln!("{DOC}: {e}");
            }
            eprintln!("failure table: {} problems", errors.len());
            Ok(ExitCode::FAILURE)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: &str = include_str!("../../docs/failure-table.md");

    fn registry() -> Vec<String> {
        trueroot_vmtest::scenarios::all()
            .iter()
            .map(|s| s.name.to_owned())
            .collect()
    }

    fn table(rows: &str) -> String {
        format!("# t\n\n| Condition | Resulting state | Test |\n|---|---|---|\n{rows}\n")
    }

    fn errors(md: &str) -> Vec<String> {
        check(md, &registry()).expect_err("check must reject this table")
    }

    #[test]
    fn check_accepts_known_scenarios() {
        assert_eq!(check(TABLE, &registry()), Ok(()));
        assert_eq!(
            summary(TABLE),
            "failure table: 55 rows, 53 tested, 2 pending (W2, W5)"
        );
    }

    #[test]
    fn check_rejects_unknown_test_name() {
        let md = table(
            "| Agent OOM | Same as a crash | `agent_oom_typo` |\n\
             | Daemon restart | Adopted | `restart_adopts_links_without_gap`, `no_such_one` |",
        );
        let e = errors(&md);
        assert_eq!(e.len(), 2, "{e:?}");
        assert!(e[0].contains("agent_oom_typo"), "{e:?}");
        assert!(e[1].contains("no_such_one"), "{e:?}");
    }

    #[test]
    fn check_rejects_pending_on_core_row() {
        let e = errors(&table(
            "| Agent crash (`kill -9`) | Links stay | `pending:W2` |",
        ));
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("pending:W2"), "{e:?}");
        assert!(e[0].contains("Agent crash"), "{e:?}");
    }

    #[test]
    fn check_allows_pending_only_as_w2_or_w5_on_later_rows() {
        let ok = table(
            "| Quarantine of a killed holder | (W2) | `pending:W2` |\n\
             | Isolation-lease expiry | (W5) | `pending:W5` |",
        );
        assert_eq!(check(&ok, &registry()), Ok(()));
        // Its scenario exists (W2, slice 1): the row may not be pending.
        let e = errors(&table("| Scanner-worker crash | (W2) | `pending:W2` |"));
        assert_eq!(e.len(), 1, "{e:?}");
        let e = errors(&table(
            "| Isolation-lease expiry | (W5) | `pending:W3` |\n\
             | Quarantine of a killed holder | (W2) | `pending:w2` |",
        ));
        assert_eq!(e.len(), 2, "{e:?}");
    }

    #[test]
    fn check_rejects_empty_cells_and_missing_tables() {
        assert_eq!(errors(&table("| Agent OOM | Same as a crash | |")).len(), 1);
        assert_eq!(
            errors(&table("| Agent OOM | `agent_oom_same_as_crash` |")).len(),
            1
        );
        assert_eq!(errors("# no table here\n").len(), 1);
        assert_eq!(errors(&table("")).len(), 1, "a table without rows");
    }
}
