//! `smoke`: the guest kernel has BTF, and the leg's BPF-LSM state is the one
//! its tier needs (`bpf` is in the LSM list on every leg but [`T1_LEGS`]).

use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};

use super::{Scenario, T1_LEGS};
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
    if T1_LEGS.contains(&ctx.distro.as_str()) {
        ensure!(!has_bpf, "bpf unexpectedly in lsm list {lsm:?}");
    } else {
        ensure!(has_bpf, "bpf missing from lsm list {lsm:?}");
    }
    Ok(())
}
