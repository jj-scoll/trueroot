//! `smoke`: the guest kernel has BTF, and the leg's BPF-LSM state is the one
//! its name promises (`ubuntu2404` has `bpf` in the LSM list, `-nolsm` lacks it).

use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};

use super::Scenario;
use crate::ctx::Ctx;

pub const SCENARIO: Scenario = Scenario {
    name: "smoke",
    distros: &[],
    run,
};

fn run(ctx: &Ctx) -> Result<()> {
    let out = Command::new("uname")
        .arg("-r")
        .output()
        .context("running uname -r")?;
    println!("uname -r: {}", String::from_utf8_lossy(&out.stdout).trim());

    let lsm = fs::read_to_string("/sys/kernel/security/lsm")
        .context("reading /sys/kernel/security/lsm")?;
    let lsm = lsm.trim();
    println!("lsm: {lsm}");

    ensure!(
        Path::new("/sys/kernel/btf/vmlinux").exists(),
        "/sys/kernel/btf/vmlinux missing (kernel built without CONFIG_DEBUG_INFO_BTF)"
    );

    let has_bpf = lsm.split(',').any(|m| m == "bpf");
    match ctx.distro.as_str() {
        "ubuntu2404" => ensure!(has_bpf, "bpf missing from lsm list {lsm:?}"),
        "ubuntu2404-nolsm" => ensure!(!has_bpf, "bpf unexpectedly in lsm list {lsm:?}"),
        _ => {}
    }
    Ok(())
}
