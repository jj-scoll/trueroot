use aya_build::{Package, Toolchain};

fn main() -> aya_build::Result<()> {
    aya_build::build_ebpf(
        [Package {
            name: "w5spike-ebpf",
            root_dir: "../ebpf",
            ..Default::default()
        }],
        Toolchain::Nightly,
    )
}
