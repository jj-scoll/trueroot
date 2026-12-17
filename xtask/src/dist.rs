//! `cargo xtask dist`: static musl release binaries via cargo-zigbuild.

use std::path::PathBuf;
use std::process::Command;

use anyhow::{Context, Result, bail};

use crate::workspace_root;

/// Supported dist targets. musl + zig as the linker gives a fully static
/// binary, so one artefact runs on every leg.
pub const TARGETS: &[&str] = &["x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl"];

/// The packages shipped in a dist build.
const PACKAGES: &[&str] = &["trueroot", "trueroot-vmtest"];

/// Validates a `--target` value against [`TARGETS`].
pub fn target(t: &str) -> Result<&'static str> {
    TARGETS
        .iter()
        .copied()
        .find(|&known| known == t)
        .with_context(|| format!("unsupported target {t:?}; expected one of {TARGETS:?}"))
}

/// The dist target that runs on this host's architecture (used by vmtest).
pub fn host_target() -> Result<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Ok("x86_64-unknown-linux-musl"),
        "aarch64" => Ok("aarch64-unknown-linux-musl"),
        other => bail!("no dist target for host architecture {other}"),
    }
}

/// The symbol-bearing twin of the shipped `trueroot`, next to it. The zig
/// link strips the shipped binary completely, so `cargo xtask size` reads
/// its symbols from this file instead.
pub const UNSTRIPPED: &str = "trueroot.unstripped";

/// `target/<target>/release/`, where [`build`] leaves the binaries.
pub fn release_dir(target: &str) -> PathBuf {
    workspace_root().join("target").join(target).join("release")
}

/// Builds every package in [`PACKAGES`] for `target` into
/// [`release_dir`], plus [`UNSTRIPPED`]. `vm_tests` turns on trueroot's
/// `vm-tests` feature (the daemon's `--test-*` switches): vmtest and bench
/// build with it, `cargo xtask dist` without.
pub fn build(target: &str, vm_tests: bool) -> Result<()> {
    let release = release_dir(target);
    let kind = if vm_tests {
        "the VM test build of "
    } else {
        ""
    };

    // The same link with stripping off, kept aside. It goes first so that the
    // shipped build below is what is left at `release/trueroot`.
    eprintln!("xtask: building {kind}trueroot (unstripped) for {target}");
    zigbuild(target, &["trueroot"], true, vm_tests)?;
    std::fs::copy(release.join("trueroot"), release.join(UNSTRIPPED))
        .with_context(|| format!("copying the unstripped binary to {UNSTRIPPED}"))?;

    eprintln!("xtask: building {kind}{PACKAGES:?} for {target}");
    zigbuild(target, PACKAGES, false, vm_tests)
}

fn zigbuild(target: &str, packages: &[&str], keep_symbols: bool, vm_tests: bool) -> Result<()> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let mut cmd = Command::new(cargo);
    cmd.current_dir(workspace_root())
        .args(["zigbuild", "--release", "--target", target]);
    for p in packages {
        cmd.args(["--package", p]);
    }
    if vm_tests {
        cmd.args(["--features", "trueroot/vm-tests"]);
    }
    // jemalloc fixes its page size at build time and fails at start on a
    // kernel with larger pages. arm64 kernels use 4, 16 or 64 KiB; 64 KiB
    // (2^16) runs on all three.
    if target.starts_with("aarch64") {
        cmd.env("JEMALLOC_SYS_WITH_LG_PAGE", "16");
    }
    if keep_symbols {
        cmd.env("CARGO_PROFILE_RELEASE_STRIP", "none");
    } else {
        cmd.env_remove("CARGO_PROFILE_RELEASE_STRIP");
    }
    let status = cmd
        .status()
        .context("running `cargo zigbuild` (is cargo-zigbuild on PATH? use `nix develop`)")?;
    if !status.success() {
        bail!("cargo zigbuild --target {target} failed: {status}");
    }
    Ok(())
}
