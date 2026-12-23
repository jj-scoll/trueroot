use aya_build::{Package, Toolchain};

/// Must match `av::rules::BUNDLED_XOR`.
const AV_RULES_XOR: u8 = 0xa5;

fn main() -> aya_build::Result<()> {
    // trueroot's own antivirus rules go into the binary encoded, so that the
    // binary does not match them.
    const AV_RULES: &str = "assets/av/trueroot.yar";
    println!("cargo:rerun-if-changed={AV_RULES}");
    let encoded: Vec<u8> = std::fs::read(AV_RULES)?
        .iter()
        .map(|b| b ^ AV_RULES_XOR)
        .collect();
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR is set"));
    std::fs::write(out.join("av_rules.bin"), encoded)?;

    let version = std::env::var("CARGO_PKG_VERSION").expect("CARGO_PKG_VERSION is set");
    let build = commit().map_or(String::new(), |c| format!("+{c}"));
    println!("cargo:rustc-env=TRUEROOT_VERSION={version}{build}");

    aya_build::build_ebpf(
        [Package {
            name: "trueroot-ebpf",
            root_dir: "../trueroot-ebpf",
            ..Default::default()
        }],
        Toolchain::Nightly,
    )
}

/// The commit this source tree is checked out at, for `trueroot::VERSION`.
/// `None` without git, and when the tree is not the root of its git
/// checkout (a source tarball unpacked inside another repository).
fn commit() -> Option<String> {
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git").args(args).output().ok()?;
        let text = String::from_utf8(out.stdout).ok()?;
        out.status.success().then(|| text.trim().to_owned())
    };
    if git(&["rev-parse", "--show-prefix"])? != "crates/trueroot/" {
        return None;
    }
    // Every commit, checkout and reset appends to HEAD's reflog.
    let log = git(&["rev-parse", "--git-path", "logs/HEAD"])?;
    if std::path::Path::new(&log).exists() {
        println!("cargo:rerun-if-changed={log}");
    }
    git(&["rev-parse", "--short=12", "HEAD"])
}
