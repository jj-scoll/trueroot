//! The workloads, and which of them a leg runs.

use anyhow::{Result, bail};

use super::result::Kind;
use super::runner::Workload;
use crate::scenarios::{LEGS, NIXOS};

pub mod cargo;
pub mod common;
pub mod firefox;
pub mod kernel;
pub mod net_storm;
pub mod nixos;
pub mod npm;
pub mod pgbench;
pub mod pinned;
pub mod storm;

/// Each workload keeps its files under `WORK_ROOT/<workload>`.
pub const WORK_ROOT: &str = "/var/tmp/trueroot-bench";

/// Every workload, in report order.
fn registry() -> Vec<Box<dyn Workload>> {
    vec![
        Box::new(kernel::KernelBuild::default()),
        Box::new(cargo::CargoBuild::default()),
        Box::new(npm::NpmCi::default()),
        Box::new(pgbench::Pgbench::default()),
        Box::new(firefox::FirefoxCold::default()),
        Box::new(nixos::NixosSwitch),
        Box::new(storm::ExecStorm::default()),
        Box::new(storm::OpenStorm::default()),
        Box::new(net_storm::NetStorm::default()),
    ]
}

/// The workloads `selector` names on `distro`: one workload by name, or the
/// groups `all`, `p7` and `calibration`. A workload that does not run on the
/// leg, or is not [`Workload::in_groups`], is left out of a group; one that
/// does not run on the leg is an error when named directly.
pub fn workloads_for(distro: &str, selector: &str) -> Result<Vec<Box<dyn Workload>>> {
    if !LEGS.contains(&distro) && distro != NIXOS {
        bail!("unknown distro {distro:?}; expected one of {LEGS:?} or {NIXOS:?}");
    }
    let all = registry();
    let group = |keep: &dyn Fn(Kind) -> bool| -> Vec<Box<dyn Workload>> {
        registry()
            .into_iter()
            .filter(|w| w.in_groups() && keep(w.kind()) && w.legs().contains(&distro))
            .collect()
    };
    match selector {
        "all" => Ok(group(&|_| true)),
        "p7" => Ok(group(&|k| k == Kind::P7)),
        "calibration" => Ok(group(&|k| k == Kind::Calibration)),
        name => {
            let Some(w) = all.into_iter().find(|w| w.name() == name) else {
                let known: Vec<_> = registry().iter().map(|w| w.name()).collect();
                bail!(
                    "unknown workload {name:?}; expected one of {known:?}, all, p7 or calibration"
                );
            };
            if !w.legs().contains(&distro) {
                bail!(
                    "workload {name} does not run on {distro}; its legs are {:?}",
                    w.legs()
                );
            }
            Ok(vec![w])
        }
    }
}
