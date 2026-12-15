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

    aya_build::build_ebpf(
        [Package {
            name: "trueroot-ebpf",
            root_dir: "../trueroot-ebpf",
            ..Default::default()
        }],
        Toolchain::Nightly,
    )
}
