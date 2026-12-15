//! `cargo_build`: a release build of one pinned crate that ships its own
//! `Cargo.lock`, offline.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};

use super::common::{as_user, install, timed, tool_version, user_dir, work_dir};
use super::pinned::{self, fetch};
use crate::bench::result::{Kind, Metric};
use crate::bench::runner::{DriverKind, Measurement, Workload};
use crate::bench::stats::Direction;

#[derive(Default)]
pub struct CargoBuild {
    src: PathBuf,
}

impl CargoBuild {
    fn prepare_inner(&mut self) -> Result<BTreeMap<String, String>, String> {
        install(&["cargo", "gcc", "tar", "gzip"])?;
        let work = work_dir(self.name());
        user_dir(&work, true)?;
        let pin = pinned::get("cargo-crate");
        let krate = fetch(pin, &work)?;
        let krate = krate.to_string_lossy();
        self.src = work.join("src");
        user_dir(&self.src, true)?;
        as_user(
            &["tar", "-xzf", &krate, "--strip-components=1", "-C", "src"],
            &work,
        )?;
        // The only network use: the dependencies named by the shipped lock.
        as_user(&["cargo", "fetch", "--locked"], &self.src)?;
        Ok(BTreeMap::from([
            ("cargo_build.source".to_owned(), pin.url.to_owned()),
            ("cargo".to_owned(), tool_version(&["cargo", "--version"])),
            ("rustc".to_owned(), tool_version(&["rustc", "--version"])),
        ]))
    }
}

impl Workload for CargoBuild {
    fn name(&self) -> &'static str {
        "cargo_build"
    }
    fn kind(&self) -> Kind {
        Kind::P7
    }
    fn metric(&self) -> Metric {
        Metric {
            name: "wall".into(),
            unit: "s".into(),
            direction: Direction::LowerIsBetter,
        }
    }
    fn default_reps(&self) -> usize {
        5
    }
    fn legs(&self) -> &'static [&'static str] {
        &["fedora"]
    }
    fn driver(&self) -> DriverKind {
        DriverKind::Harness
    }
    fn prepare(&mut self) -> Result<BTreeMap<String, String>, String> {
        self.prepare_inner()
    }
    fn reset(&mut self) -> Result<()> {
        let target = self.src.join("target");
        match fs::remove_dir_all(&target) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(e).with_context(|| format!("removing {}", target.display()))
            }
            _ => Ok(()),
        }
    }
    fn run(&mut self) -> Result<Measurement> {
        let log = work_dir(self.name()).join("build.log");
        let wall = timed(
            &["cargo", "build", "--release", "--offline", "--locked"],
            &self.src,
            &log,
        )?;
        Ok(Measurement {
            value: wall,
            extra: BTreeMap::new(),
        })
    }
}
