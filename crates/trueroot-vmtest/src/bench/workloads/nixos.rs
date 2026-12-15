//! `nixos_switch`: `switch-to-configuration test` between two prebuilt
//! specialisations of the booted system (`nix/tests/bench.nix`). It leaves
//! out evaluation and build, so it is not a full `nixos-rebuild switch`.
//!
//! Each arm is a pair of specialisations, `off-a`/`off-b` (module disabled)
//! and `on-a`/`on-b` (module enabled). The driver switches to the arm's
//! `-a`; the timed region is the switch from `-a` to `-b`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::Instant;

use anyhow::{Context, Result, bail, ensure};

use crate::bench::result::{Kind, Metric};
use crate::bench::runner::{DriverKind, Measurement, Workload};
use crate::bench::stats::Direction;
use crate::scenarios::NIXOS;

/// The arm prefixes: `off-*` has the module disabled, `on-*` enabled.
pub const OFF: &str = "off";
pub const ON: &str = "on";

static BASE: OnceLock<PathBuf> = OnceLock::new();

/// Sets the booted system's store path (`--nixos-base`), under which the
/// specialisations live. The first call wins.
pub fn set_base(base: &Path) {
    let _ = BASE.set(base.to_owned());
}

pub fn base() -> Option<&'static Path> {
    BASE.get().map(PathBuf::as_path)
}

/// `<base>/specialisation/<prefix>-<variant>`.
pub fn specialisation(base: &Path, prefix: &str, variant: &str) -> PathBuf {
    base.join("specialisation")
        .join(format!("{prefix}-{variant}"))
}

/// `switch-to-configuration test` of `system`; returns wall seconds.
pub fn switch_to(system: &Path) -> Result<f64> {
    let bin = system.join("bin/switch-to-configuration");
    let started = Instant::now();
    let out = Command::new(&bin)
        .arg("test")
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("running {}", bin.display()))?;
    let wall = started.elapsed().as_secs_f64();
    ensure!(
        out.status.success(),
        "{} test exited {}: {}",
        bin.display(),
        out.status,
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(wall)
}

#[derive(Default)]
pub struct NixosSwitch;

impl NixosSwitch {
    /// The arm the driver put the machine in, read from which
    /// specialisation `/run/current-system` is.
    fn arm(base: &Path) -> Result<&'static str> {
        let current =
            fs::canonicalize("/run/current-system").context("reading /run/current-system")?;
        for prefix in [OFF, ON] {
            for variant in ["a", "b"] {
                if fs::canonicalize(specialisation(base, prefix, variant))
                    .ok()
                    .as_ref()
                    == Some(&current)
                {
                    return Ok(prefix);
                }
            }
        }
        bail!(
            "{} is not one of the benchmark specialisations",
            current.display()
        )
    }
}

impl Workload for NixosSwitch {
    fn name(&self) -> &'static str {
        "nixos_switch"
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
        &[NIXOS]
    }
    fn driver(&self) -> DriverKind {
        DriverKind::Nixos
    }
    fn prepare(&mut self) -> Result<BTreeMap<String, String>, String> {
        let base = base().ok_or("--nixos-base was not given")?;
        for prefix in [OFF, ON] {
            for variant in ["a", "b"] {
                let s = specialisation(base, prefix, variant);
                if !s.join("bin/switch-to-configuration").is_file() {
                    return Err(format!("{} is not a system", s.display()));
                }
            }
        }
        let version = fs::read_to_string(base.join("nixos-version")).unwrap_or_default();
        Ok(BTreeMap::from([
            ("nixos".to_owned(), version.trim().to_owned()),
            (
                "nixos_switch.method".to_owned(),
                "switch-to-configuration test, -a to -b; no evaluation, no build".to_owned(),
            ),
        ]))
    }
    fn reset(&mut self) -> Result<()> {
        let base = base().context("--nixos-base was not given")?;
        switch_to(&specialisation(base, Self::arm(base)?, "a")).map(drop)
    }
    fn run(&mut self) -> Result<Measurement> {
        let base = base().context("--nixos-base was not given")?;
        let wall = switch_to(&specialisation(base, Self::arm(base)?, "b"))?;
        Ok(Measurement {
            value: wall,
            extra: BTreeMap::new(),
        })
    }
}
