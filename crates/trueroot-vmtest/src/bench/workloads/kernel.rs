//! `kernel_build`: a kernel.org tarball built from `tinyconfig` plus a
//! fixed fragment.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use anyhow::Result;

use super::common::{as_user, install, nproc, timed, tool_version, user_dir, work_dir};
use super::pinned::{self, fetch};
use crate::bench::result::{Kind, Metric};
use crate::bench::runner::{DriverKind, Measurement, Workload};
use crate::bench::stats::Direction;

/// Options merged over `tinyconfig`, sized so one build takes long enough.
const FRAGMENT: &str = include_str!("../../../bench-fixtures/kernel.fragment");

const PACKAGES: &[&str] = &[
    "gcc",
    "make",
    "flex",
    "bison",
    "bc",
    "perl",
    "tar",
    "xz",
    "diffutils",
    "findutils",
    "elfutils-libelf-devel",
    "openssl-devel",
];

#[derive(Default)]
pub struct KernelBuild {
    src: PathBuf,
}

impl KernelBuild {
    fn prepare_inner(&mut self) -> Result<BTreeMap<String, String>, String> {
        install(PACKAGES)?;
        let work = work_dir(self.name());
        user_dir(&work, true)?;
        let pin = pinned::get("linux");
        let tarball = fetch(pin, &work)?;
        let tarball = tarball.to_string_lossy();
        self.src = work.join("src");
        user_dir(&self.src, true)?;
        as_user(
            &["tar", "-xf", &tarball, "--strip-components=1", "-C", "src"],
            &work,
        )?;
        as_user(&["make", "tinyconfig"], &self.src)?;
        fs::write(work.join("kernel.fragment"), FRAGMENT)
            .map_err(|e| format!("writing the config fragment: {e}"))?;
        as_user(
            &[
                "./scripts/kconfig/merge_config.sh",
                "-m",
                ".config",
                "../kernel.fragment",
            ],
            &self.src,
        )?;
        as_user(&["make", "olddefconfig"], &self.src)?;
        let config = as_user(&["sha256sum", ".config"], &self.src)?;
        Ok(BTreeMap::from([
            ("kernel_build.source".to_owned(), pin.url.to_owned()),
            (
                "kernel_build.config_sha256".to_owned(),
                config
                    .split_ascii_whitespace()
                    .next()
                    .unwrap_or("unknown")
                    .to_owned(),
            ),
            ("gcc".to_owned(), tool_version(&["gcc", "--version"])),
            ("make".to_owned(), tool_version(&["make", "--version"])),
        ]))
    }
}

impl Workload for KernelBuild {
    fn name(&self) -> &'static str {
        "kernel_build"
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
        as_user(&["make", "clean"], &self.src)
            .map(drop)
            .map_err(anyhow::Error::msg)
    }
    fn run(&mut self) -> Result<Measurement> {
        let jobs = format!("-j{}", nproc());
        let log = work_dir(self.name()).join("build.log");
        let wall = timed(&["make", &jobs], &self.src, &log)?;
        Ok(Measurement {
            value: wall,
            extra: BTreeMap::new(),
        })
    }
}
