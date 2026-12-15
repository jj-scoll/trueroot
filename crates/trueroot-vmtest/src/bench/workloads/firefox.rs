//! `firefox_cold`: Fedora's Firefox, headless, from a fresh profile to a
//! screenshot of a local page.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use anyhow::{Result, ensure};

use super::common::{install, timed, tool_version, user_dir, work_dir};
use crate::bench::result::{Kind, Metric};
use crate::bench::runner::{DriverKind, Measurement, Workload};
use crate::bench::stats::Direction;

const PAGE: &str = include_str!("../../../bench-fixtures/firefox/page.html");

#[derive(Default)]
pub struct FirefoxCold {
    work: PathBuf,
}

impl FirefoxCold {
    fn profile(&self) -> PathBuf {
        self.work.join("profile")
    }
    fn screenshot(&self) -> PathBuf {
        self.work.join("shot.png")
    }
    fn page(&self) -> PathBuf {
        self.work.join("page.html")
    }

    fn prepare_inner(&mut self) -> Result<BTreeMap<String, String>, String> {
        install(&["firefox"])?;
        self.work = work_dir(self.name());
        user_dir(&self.work, true)?;
        fs::write(self.page(), PAGE).map_err(|e| format!("writing the page: {e}"))?;
        Ok(BTreeMap::from([(
            "firefox".to_owned(),
            tool_version(&["firefox", "--version"]),
        )]))
    }
}

impl Workload for FirefoxCold {
    fn name(&self) -> &'static str {
        "firefox_cold"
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
        let _ = fs::remove_file(self.screenshot());
        // A fresh, empty profile: every run is a first start.
        user_dir(&self.profile(), true).map_err(anyhow::Error::msg)
    }
    fn run(&mut self) -> Result<Measurement> {
        let profile = self.profile().to_string_lossy().into_owned();
        let shot = self.screenshot().to_string_lossy().into_owned();
        let url = format!("file://{}", self.page().display());
        let log = self.work.join("firefox.log");
        let wall = timed(
            &[
                "firefox",
                "--headless",
                "--profile",
                &profile,
                "--screenshot",
                &shot,
                &url,
            ],
            &self.work,
            &log,
        )?;
        let size = fs::metadata(self.screenshot()).map_or(0, |m| m.len());
        ensure!(size > 0, "firefox wrote no screenshot at {shot}");
        Ok(Measurement {
            value: wall,
            extra: BTreeMap::new(),
        })
    }
}
