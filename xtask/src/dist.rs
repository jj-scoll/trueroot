//! `cargo xtask dist`: static musl release binaries via cargo-zigbuild.

use std::path::PathBuf;
use std::process::Command;

use anyhow::{Context, Result, bail};

use crate::{size, workspace_root};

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

/// [`Profile::VmTest`] in Cargo.toml, and the directory cargo gives it.
const VMTEST_PROFILE: &str = "vmtest";

/// The cargo profile a static build uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    /// Everything that is shipped, and what CI tests.
    Release,
    /// `cargo xtask vmtest --fast`: `[profile.vmtest]` in Cargo.toml.
    VmTest,
}

impl Profile {
    /// `target/<target>/<profile>/`, where cargo leaves the binaries.
    pub fn dir(self, target: &str) -> PathBuf {
        let dir = match self {
            Self::Release => "release",
            Self::VmTest => VMTEST_PROFILE,
        };
        workspace_root().join("target").join(target).join(dir)
    }
}

/// `target/<target>/release/`, where [`build`] leaves the binaries.
pub fn release_dir(target: &str) -> PathBuf {
    Profile::Release.dir(target)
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
    zigbuild(target, &["trueroot"], Profile::Release, true, vm_tests)?;
    std::fs::copy(release.join("trueroot"), release.join(UNSTRIPPED))
        .with_context(|| format!("copying the unstripped binary to {UNSTRIPPED}"))?;

    eprintln!("xtask: building {kind}{PACKAGES:?} for {target}");
    zigbuild(target, PACKAGES, Profile::Release, false, vm_tests)
}

/// The VM test build of [`PACKAGES`] with the quick `vmtest` profile, into
/// [`Profile::VmTest`]'s directory. No [`UNSTRIPPED`] twin: nothing in a VM
/// run reads it. The eBPF object is the one [`build`] makes: aya-build
/// compiles it with `--release` whatever profile the daemon gets.
pub fn build_fast(target: &str) -> Result<()> {
    eprintln!("xtask: building the fast VM test build of {PACKAGES:?} for {target}");
    zigbuild(target, PACKAGES, Profile::VmTest, false, true)
}

/// What is wrong with the allocators in a binary with these symbols: jemalloc
/// must be its `malloc` too, or SQLite allocates from zig's libc, whose
/// `malloc` never gives small blocks back. zig's symbols are weak and
/// jemalloc's are not, which a new version of either could change.
fn allocator_faults(names: &[&str]) -> Vec<String> {
    let mut faults: Vec<String> = names
        .iter()
        .filter(|n| n.contains("SmpAllocator") || n.starts_with("c.malloc."))
        .map(|n| format!("zig's `{n}` is linked"))
        .collect();
    // jemalloc's own entry point, which the Rust allocator calls. Built with
    // a prefix it is `_rjem_sdallocx`, and `malloc` is somebody else's.
    if !names.contains(&"sdallocx") {
        faults.push("no `sdallocx`: jemalloc is prefixed or missing".into());
    }
    faults
}

/// Fails if the [`UNSTRIPPED`] binary for `target` has a second allocator.
pub fn check_allocator(target: &str) -> Result<()> {
    let path = release_dir(target).join(UNSTRIPPED);
    let data = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    let syms = size::symbols(&data).with_context(|| path.display().to_string())?;
    let names: Vec<&str> = syms.iter().map(|s| s.name.as_str()).collect();
    let faults = allocator_faults(&names);
    if !faults.is_empty() {
        bail!(
            "{}: jemalloc is not the only allocator: {}",
            path.display(),
            faults.join("; ")
        );
    }
    println!("xtask: {}: jemalloc is the only allocator", path.display());
    Ok(())
}

fn zigbuild_args<'a>(
    target: &'a str,
    packages: &[&'a str],
    profile: Profile,
    vm_tests: bool,
) -> Vec<&'a str> {
    let mut args = vec!["zigbuild"];
    match profile {
        Profile::Release => args.push("--release"),
        Profile::VmTest => args.extend(["--profile", VMTEST_PROFILE]),
    }
    args.extend(["--target", target]);
    for p in packages {
        args.extend(["--package", p]);
    }
    if vm_tests {
        args.extend(["--features", "trueroot/vm-tests"]);
    }
    args
}

fn zigbuild(
    target: &str,
    packages: &[&str],
    profile: Profile,
    keep_symbols: bool,
    vm_tests: bool,
) -> Result<()> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let mut cmd = Command::new(cargo);
    cmd.current_dir(workspace_root())
        .args(zigbuild_args(target, packages, profile, vm_tests));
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

#[cfg(test)]
mod tests {
    use super::{Profile, allocator_faults, zigbuild_args};

    const T: &str = "x86_64-unknown-linux-musl";

    #[test]
    fn release_is_what_dist_and_a_plain_vmtest_build() {
        assert_eq!(
            zigbuild_args(T, &["trueroot"], Profile::Release, false),
            [
                "zigbuild",
                "--release",
                "--target",
                T,
                "--package",
                "trueroot"
            ]
        );
        assert_eq!(
            zigbuild_args(T, &["trueroot"], Profile::Release, true)[6..],
            ["--features", "trueroot/vm-tests"]
        );
    }

    #[test]
    fn a_fast_build_uses_the_vmtest_profile_and_its_directory() {
        let args = zigbuild_args(T, &["trueroot"], Profile::VmTest, true);
        assert_eq!(args[..3], ["zigbuild", "--profile", "vmtest"]);
        assert!(!args.contains(&"--release"), "{args:?}");
        assert!(Profile::VmTest.dir(T).ends_with(format!("{T}/vmtest")));
        assert!(Profile::Release.dir(T).ends_with(format!("{T}/release")));
    }

    /// Allocator symbols of the static build, as `nm` lists them.
    const JEMALLOC: &[&str] = &["malloc", "free", "realloc", "sdallocx"];
    const ZIG: &[&str] = &[
        "c.malloc.malloc",
        "c.malloc.free",
        "heap.SmpAllocator.alloc",
        "heap.SmpAllocator.global",
    ];

    #[test]
    fn jemalloc_alone_is_accepted() {
        assert_eq!(allocator_faults(JEMALLOC), [""; 0]);
    }

    /// jemalloc for Rust only, under its prefix, and zig's `malloc` for C.
    #[test]
    fn a_prefixed_jemalloc_beside_zigs_malloc_is_refused() {
        let names = [&["malloc", "free", "_rjem_malloc", "_rjem_sdallocx"], ZIG].concat();
        let faults = allocator_faults(&names).join("; ");
        assert!(faults.contains("heap.SmpAllocator.alloc"), "{faults}");
        assert!(faults.contains("no `sdallocx`"), "{faults}");
    }

    /// One function of zig's that is still linked would free or grow a
    /// jemalloc pointer.
    #[test]
    fn a_remnant_of_zigs_malloc_is_refused() {
        let names = [JEMALLOC, &["c.malloc.reallocarray"]].concat();
        assert_eq!(allocator_faults(&names).len(), 1);
    }

    #[test]
    fn a_stripped_binary_is_refused() {
        assert!(!allocator_faults(&[]).is_empty());
    }
}
