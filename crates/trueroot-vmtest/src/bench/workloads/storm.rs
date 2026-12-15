//! The two calibration workloads: a storm of execs and a storm of opens.
//! They are not on the P7 list; they bound the per-event cost of the two
//! hottest hooks, and run on every Lima leg.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Instant;

use anyhow::{Context, Result, ensure};

use super::WORK_ROOT;
use crate::bench::result::{Kind, Metric};
use crate::bench::runner::{DriverKind, Measurement, Workload};
use crate::bench::stats::Direction;
use crate::scenarios::LEGS;

fn wall_seconds() -> Metric {
    Metric {
        name: "wall".into(),
        unit: "s".into(),
        direction: Direction::LowerIsBetter,
    }
}

/// `execs` runs of `/bin/sh -c true`, shared between `workers` threads.
pub struct ExecStorm {
    pub execs: u32,
    pub workers: u32,
}

impl Default for ExecStorm {
    /// The load W8 measured with.
    fn default() -> Self {
        Self {
            execs: 20_000,
            workers: 8,
        }
    }
}

impl Workload for ExecStorm {
    fn name(&self) -> &'static str {
        "exec_storm"
    }
    fn kind(&self) -> Kind {
        Kind::Calibration
    }
    fn metric(&self) -> Metric {
        wall_seconds()
    }
    fn default_reps(&self) -> usize {
        10
    }
    fn legs(&self) -> &'static [&'static str] {
        LEGS
    }
    fn driver(&self) -> DriverKind {
        DriverKind::Harness
    }
    fn prepare(&mut self) -> Result<BTreeMap<String, String>, String> {
        Ok(BTreeMap::from([(
            "exec_storm".to_owned(),
            format!("{} x /bin/sh -c true, {} threads", self.execs, self.workers),
        )]))
    }
    fn reset(&mut self) -> Result<()> {
        Ok(())
    }
    fn run(&mut self) -> Result<Measurement> {
        let workers = self.workers.max(1);
        let started = Instant::now();
        let handles: Vec<_> = (0..workers)
            .map(|i| {
                // The first `execs % workers` threads take one more.
                let n = self.execs / workers + u32::from(i < self.execs % workers);
                thread::spawn(move || -> Result<()> {
                    for _ in 0..n {
                        let status = Command::new("/bin/sh")
                            .args(["-c", "true"])
                            .stdin(Stdio::null())
                            .status()
                            .context("running /bin/sh -c true")?;
                        ensure!(status.success(), "/bin/sh -c true exited {status}");
                    }
                    Ok(())
                })
            })
            .collect();
        for h in handles {
            h.join()
                .map_err(|_| anyhow::anyhow!("an exec worker panicked"))??;
        }
        let wall = started.elapsed().as_secs_f64();
        Ok(Measurement {
            value: wall,
            extra: BTreeMap::from([(
                "us_per_exec".to_owned(),
                wall * 1e6 / f64::from(self.execs.max(1)),
            )]),
        })
    }
}

/// `opens` opens and closes, in turn, over `FILES` small files, from the
/// harness process.
pub struct OpenStorm {
    pub opens: u32,
    files: Vec<PathBuf>,
}

const FILES: u32 = 1000;

impl Default for OpenStorm {
    fn default() -> Self {
        Self {
            opens: 2_000_000,
            files: Vec::new(),
        }
    }
}

impl Workload for OpenStorm {
    fn name(&self) -> &'static str {
        "open_storm"
    }
    fn kind(&self) -> Kind {
        Kind::Calibration
    }
    fn metric(&self) -> Metric {
        wall_seconds()
    }
    fn default_reps(&self) -> usize {
        10
    }
    fn legs(&self) -> &'static [&'static str] {
        LEGS
    }
    fn driver(&self) -> DriverKind {
        DriverKind::Harness
    }
    fn prepare(&mut self) -> Result<BTreeMap<String, String>, String> {
        let dir = PathBuf::from(WORK_ROOT).join(self.name());
        fs::create_dir_all(&dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
        self.files = (0..FILES).map(|i| dir.join(format!("f{i:04}"))).collect();
        for f in &self.files {
            fs::write(f, b"trueroot open_storm\n")
                .map_err(|e| format!("writing {}: {e}", f.display()))?;
        }
        Ok(BTreeMap::from([(
            "open_storm".to_owned(),
            format!("{} opens over {FILES} files", self.opens),
        )]))
    }
    fn reset(&mut self) -> Result<()> {
        Ok(())
    }
    fn run(&mut self) -> Result<Measurement> {
        ensure!(!self.files.is_empty(), "open_storm was not prepared");
        let started = Instant::now();
        for f in self.files.iter().cycle().take(self.opens as usize) {
            drop(File::open(f).with_context(|| format!("opening {}", f.display()))?);
        }
        let wall = started.elapsed().as_secs_f64();
        Ok(Measurement {
            value: wall,
            extra: BTreeMap::from([(
                "ns_per_open".to_owned(),
                wall * 1e9 / f64::from(self.opens.max(1)),
            )]),
        })
    }
}
