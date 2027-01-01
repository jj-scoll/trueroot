//! Developer automation: `cargo xtask dist`, `cargo xtask size`,
//! `cargo xtask vmtest`, `cargo xtask bench`, `cargo xtask dogfood-report`, `cargo xtask failure-table-check`,
//! `cargo xtask sigma-boundary-check`, `cargo xtask licences`,
//! `cargo xtask licences-check` and `cargo xtask test-switch-check`.

mod bench;
// The scenario-claims table, shared with `trueroot-vmtest` (no `crate::`
// imports in it); xtask does not use every item.
#[allow(dead_code)]
#[path = "../../crates/trueroot-vmtest/src/scenarios/claims.rs"]
mod claims;
mod dist;
mod dogfood_report;
mod failure_table;
mod licences;
mod sigma_boundary;
mod size;
mod test_switches;
mod vmtest;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, bail};

const USAGE: &str = "usage:
  cargo xtask dist [--target x86_64-unknown-linux-musl|aarch64-unknown-linux-musl]
  cargo xtask size [--target x86_64-unknown-linux-musl|aarch64-unknown-linux-musl]
  cargo xtask vmtest --distro <leg|list|all> [--scenario <name|all>] [--jobs N] [--shards N] [--changed [<base>]] [--hold] [--keep] [--fast | --prebuilt <dir>]
  cargo xtask bench --distro <leg|list|all> [--workload <name|all|p7|calibration>] [--arms off,audit] [--reps N] [--label <name>] [--keep]
  cargo xtask dogfood-report --host <user@host> [--since 7d] [--ssh-config <path>]
  cargo xtask failure-table-check
  cargo xtask sigma-boundary-check
  cargo xtask licences
  cargo xtask licences-check
  cargo xtask test-switch-check <binary>

  --distro takes one leg, a comma-separated list (debian12,alma9) or all. Legs:
  fedora, debian12, ubuntu2404, ubuntu2404-nolsm, alma9, ubuntu2604, al2023,
  debian13.
  bench runs one leg at a time on trueroot-bench-<distro>-<tag> instances and
  writes target/bench/<distro>[-<label>].json; it fails when a workload was
  skipped or is invalid, never on an overhead value.
  vmtest names instances trueroot-<distro>-<tag>; <tag> hashes the repo path,
  or set TRUEROOT_VM_TAG ([a-z0-9]{1,12}).
  --jobs N runs up to N legs at once (default 1).
  --shards N splits each leg's `all` run over N VMs at once, instances
  trueroot-<distro>-<tag>-s<k>, so --jobs J starts up to J*N VMs.
  --changed [<base>] runs only the scenario modules that the files changed
  since `git merge-base <base> HEAD` (default origin/main), plus untracked
  files, can affect; it prints the selection and why. A base that is not
  found (or a shallow clone without it) runs everything.
  --hold (with --shards) starts most daemons in 2 s instead of 9: each VM keeps
  empty programs on the daemon's kernel functions, except for the scenarios
  that this could change (crates/trueroot-vmtest/src/hold.rs). For pull
  requests; main and the nightly run without.
  vmtest stops each instance after its leg; --keep leaves it running.
  --fast builds with the `vmtest` profile (Cargo.toml) instead of release: a
  much quicker rebuild after a small edit, with the same eBPF object. It is for
  trying a change; CI and `dist` test and ship the release build.
  --prebuilt <dir> stages trueroot and trueroot-vmtest from <dir> instead of
  building them (CI builds them once for every leg).
  size reports SQLite's share of the dist trueroot binary (K-STORE-3); run dist first.
  sigma-boundary-check proves the sigma-eval dependency compiles in nothing
  from outside its own crate directory (skipped while there is none).
  licences writes THIRD-PARTY-LICENSES from the linked crates and the dev
  shell's toolchains; licences-check fails when the file is stale.
  dist builds without the `vm-tests` feature and fails if the trueroot it
  built names a daemon `--test-*` switch or has an allocator besides jemalloc;
  vmtest and bench build with the feature and are not checked.
  test-switch-check runs that check on <binary>.";

fn main() -> ExitCode {
    match run(std::env::args().skip(1).collect()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("xtask: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Vec<String>) -> Result<ExitCode> {
    let Some((cmd, rest)) = args.split_first() else {
        bail!("missing command\n{USAGE}");
    };
    match cmd.as_str() {
        "dist" => {
            let mut flags = Flags::parse(rest, &["--target"])?;
            let targets = match flags.take("--target") {
                Some(t) => vec![dist::target(&t)?],
                None => dist::TARGETS.to_vec(),
            };
            for t in targets {
                dist::build(t, false)?;
                dist::check_allocator(t)?;
                test_switches::check(&dist::release_dir(t).join("trueroot"))?;
            }
            Ok(ExitCode::SUCCESS)
        }
        "size" => {
            let mut flags = Flags::parse(rest, &["--target"])?;
            size::run(flags.take("--target").as_deref())
        }
        "vmtest" => {
            let (rest, keep) = take_switch(rest, "--keep");
            let (rest, fast) = take_switch(&rest, "--fast");
            let (rest, hold) = take_switch(&rest, "--hold");
            let (rest, changed) = take_changed(&rest);
            let mut flags = Flags::parse(
                &rest,
                &["--distro", "--scenario", "--jobs", "--shards", "--prebuilt"],
            )?;
            let distro = flags
                .take("--distro")
                .with_context(|| format!("--distro is required\n{USAGE}"))?;
            let scenario = flags.take("--scenario").unwrap_or_else(|| "all".into());
            let count = |flag: &str, v: Option<String>| match v {
                Some(j) => j
                    .parse::<usize>()
                    .with_context(|| format!("invalid {flag} {j:?}: expected a number\n{USAGE}")),
                None => Ok(1),
            };
            let jobs = count("--jobs", flags.take("--jobs"))?;
            let shards = count("--shards", flags.take("--shards"))?;
            let binaries =
                vmtest::Binaries::from_flags(flags.take("--prebuilt").map(PathBuf::from), fast)?;
            let failed = vmtest::run(
                &distro,
                &scenario,
                jobs,
                shards,
                keep,
                &binaries,
                changed.as_deref(),
                hold,
            )?;
            Ok(if failed {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            })
        }
        "bench" => {
            let keep = rest.iter().any(|a| a == "--keep");
            let rest: Vec<String> = rest.iter().filter(|a| *a != "--keep").cloned().collect();
            let mut flags = Flags::parse(
                &rest,
                &["--distro", "--workload", "--arms", "--reps", "--label"],
            )?;
            let distro = flags
                .take("--distro")
                .with_context(|| format!("--distro is required\n{USAGE}"))?;
            let workload = flags.take("--workload").unwrap_or_else(|| "all".into());
            let reps = flags
                .take("--reps")
                .map(|r| {
                    r.parse::<usize>().with_context(|| {
                        format!("invalid --reps {r:?}: expected a number\n{USAGE}")
                    })
                })
                .transpose()?;
            let failed = bench::run(
                &distro,
                &workload,
                flags.take("--arms").as_deref(),
                reps,
                flags.take("--label").as_deref(),
                keep,
            )?;
            Ok(if failed {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            })
        }
        "dogfood-report" => {
            let mut flags = Flags::parse(rest, &["--host", "--since", "--ssh-config"])?;
            let host = flags
                .take("--host")
                .with_context(|| format!("--host is required\n{USAGE}"))?;
            let since_days = dogfood_report::parse_since_days(
                &flags.take("--since").unwrap_or_else(|| "7d".into()),
            )?;
            let ssh_config = flags.take("--ssh-config").map(PathBuf::from);
            dogfood_report::run(&host, since_days, ssh_config.as_deref())?;
            Ok(ExitCode::SUCCESS)
        }
        "failure-table-check" => {
            if let Some(extra) = rest.first() {
                bail!("unexpected argument {extra:?}\n{USAGE}");
            }
            failure_table::run(&workspace_root())
        }
        "sigma-boundary-check" => {
            if let Some(extra) = rest.first() {
                bail!("unexpected argument {extra:?}\n{USAGE}");
            }
            sigma_boundary::run(&workspace_root())
        }
        "licences" | "licences-check" => {
            if let Some(extra) = rest.first() {
                bail!("unexpected argument {extra:?}\n{USAGE}");
            }
            licences::run(&workspace_root(), cmd == "licences-check")
        }
        "test-switch-check" => match rest {
            [bin] => test_switches::run(std::path::Path::new(bin)),
            _ => bail!("test-switch-check takes one binary path\n{USAGE}"),
        },
        "-h" | "--help" | "help" => {
            println!("{USAGE}");
            Ok(ExitCode::SUCCESS)
        }
        other => bail!("unknown command {other:?}\n{USAGE}"),
    }
}

/// Removes the valueless `switch` from `args`. Returns the rest and whether it
/// was there.
fn take_switch(args: &[String], switch: &str) -> (Vec<String>, bool) {
    let rest: Vec<String> = args.iter().filter(|a| *a != switch).cloned().collect();
    let found = rest.len() < args.len();
    (rest, found)
}

/// Removes `--changed [<base>]` from `args`: the base is the next argument
/// unless that is missing or another flag. Returns the rest and the base
/// (`origin/main` when `--changed` has none).
fn take_changed(args: &[String]) -> (Vec<String>, Option<String>) {
    let Some(i) = args.iter().position(|a| a == "--changed") else {
        return (args.to_vec(), None);
    };
    let base = args.get(i + 1).filter(|a| !a.starts_with("--"));
    let end = i + 1 + usize::from(base.is_some());
    let rest = args[..i].iter().chain(&args[end..]).cloned().collect();
    (
        rest,
        Some(base.cloned().unwrap_or_else(|| "origin/main".to_owned())),
    )
}

/// `--flag value` pairs; every flag takes exactly one value.
struct Flags(Vec<(String, String)>);

impl Flags {
    fn parse(args: &[String], known: &[&str]) -> Result<Self> {
        let mut out = Vec::new();
        let mut it = args.iter();
        while let Some(flag) = it.next() {
            if !known.contains(&flag.as_str()) {
                bail!("unexpected argument {flag:?}\n{USAGE}");
            }
            let value = it
                .next()
                .with_context(|| format!("{flag} needs a value\n{USAGE}"))?;
            out.push((flag.clone(), value.clone()));
        }
        Ok(Self(out))
    }

    fn take(&mut self, flag: &str) -> Option<String> {
        let i = self.0.iter().position(|(f, _)| f == flag)?;
        Some(self.0.remove(i).1)
    }
}

/// The workspace root (xtask lives one level below it).
fn workspace_root() -> PathBuf {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest
        .parent()
        .expect("xtask has a parent directory")
        .to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::{take_changed, take_switch};

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn a_switch_takes_no_value_and_may_stand_anywhere() {
        let rest = args(&["--distro", "debian12"]);
        for with in [
            &["--fast", "--distro", "debian12"][..],
            &["--distro", "debian12", "--fast"][..],
        ] {
            assert_eq!(take_switch(&args(with), "--fast"), (rest.clone(), true));
        }
        assert_eq!(take_switch(&rest, "--fast"), (rest.clone(), false));
        // Another switch is not taken for it.
        let keep = args(&["--keep"]);
        assert_eq!(take_switch(&keep, "--fast"), (keep.clone(), false));
    }

    #[test]
    fn changed_takes_an_optional_base() {
        let a = args(&["--distro", "debian12", "--changed"]);
        assert_eq!(
            take_changed(&a),
            (args(&["--distro", "debian12"]), Some("origin/main".into()))
        );
        let a = args(&["--changed", "--distro", "debian12"]);
        assert_eq!(
            take_changed(&a),
            (args(&["--distro", "debian12"]), Some("origin/main".into()))
        );
        let a = args(&["--changed", "release", "--distro", "debian12"]);
        assert_eq!(
            take_changed(&a),
            (args(&["--distro", "debian12"]), Some("release".into()))
        );
        let a = args(&["--distro", "debian12"]);
        assert_eq!(take_changed(&a), (a.clone(), None));
    }
}
