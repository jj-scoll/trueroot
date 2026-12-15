//! `pgbench`: PostgreSQL's own benchmark against a local server that
//! listens on a unix socket only.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};

use super::common::{as_user, install, timed, tool_version, user_dir, work_dir};
use crate::bench::result::{Kind, Metric};
use crate::bench::runner::{DriverKind, Measurement, Workload};
use crate::bench::stats::Direction;

/// `pgbench -i -s`: 100,000 accounts per unit.
const SCALE: u32 = 10;
/// `pgbench -T`.
const SECONDS: u32 = 30;
const CLIENTS: u32 = 8;
const THREADS: u32 = 4;
const DATABASE: &str = "bench";

/// The `tps = <number>` line of pgbench's report.
pub fn parse_tps(stdout: &str) -> Option<f64> {
    stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("tps = "))?
        .split_ascii_whitespace()
        .next()?
        .parse()
        .ok()
}

/// The 95th percentile (nearest rank) of the per-transaction log `pgbench
/// -l` writes; its third column is the latency in microseconds. In ms.
pub fn p95_latency_ms(log: &str) -> Option<f64> {
    let mut us: Vec<u64> = log
        .lines()
        .filter_map(|l| l.split_ascii_whitespace().nth(2)?.parse().ok())
        .collect();
    us.sort_unstable();
    let rank = (us.len() * 95).div_ceil(100);
    let p95 = *us.get(rank.checked_sub(1)?)?;
    Some(p95 as f64 / 1000.0)
}

#[derive(Default)]
pub struct Pgbench {
    work: PathBuf,
}

impl Pgbench {
    fn data(&self) -> String {
        self.work.join("data").to_string_lossy().into_owned()
    }
    fn sock(&self) -> String {
        self.work.join("sock").to_string_lossy().into_owned()
    }
    fn logs(&self) -> PathBuf {
        self.work.join("logs")
    }

    fn stop(&self) {
        // Fails when no server runs, which is fine.
        let _ = as_user(
            &["pg_ctl", "-D", &self.data(), "-m", "fast", "-w", "stop"],
            &self.work,
        );
    }

    fn start(&self) -> Result<(), String> {
        let server_log = self.work.join("server.log");
        as_user(
            &[
                "pg_ctl",
                "-D",
                &self.data(),
                "-l",
                &server_log.to_string_lossy(),
                "-w",
                "start",
            ],
            &self.work,
        )
        .map(drop)
    }

    fn prepare_inner(&mut self) -> Result<BTreeMap<String, String>, String> {
        install(&["postgresql-server", "postgresql-contrib"])?;
        self.work = work_dir(self.name());
        // A server from an earlier run still holds the old data directory.
        if self.work.join("data").is_dir() {
            self.stop();
        }
        user_dir(&self.work, true)?;
        user_dir(&self.work.join("sock"), true)?;
        as_user(
            &["initdb", "-D", &self.data(), "--auth=trust", "--no-sync"],
            &self.work,
        )?;
        // No TCP listener at all: the timed client runs in an empty network
        // namespace and reaches the server through the socket file.
        let conf = format!(
            "\nlisten_addresses = ''\nunix_socket_directories = '{}'\n",
            self.sock()
        );
        let conf_path = self.work.join("data/postgresql.auto.conf");
        let existing = fs::read_to_string(&conf_path).unwrap_or_default();
        fs::write(&conf_path, existing + &conf)
            .map_err(|e| format!("writing {}: {e}", conf_path.display()))?;
        self.start()?;
        as_user(&["createdb", "-h", &self.sock(), DATABASE], &self.work)?;
        as_user(
            &[
                "pgbench",
                "-h",
                &self.sock(),
                "-i",
                "-s",
                &SCALE.to_string(),
                DATABASE,
            ],
            &self.work,
        )?;
        self.stop();
        Ok(BTreeMap::from([
            (
                "pgbench".to_owned(),
                tool_version(&["pgbench", "--version"]),
            ),
            (
                "postgres".to_owned(),
                tool_version(&["postgres", "--version"]),
            ),
            (
                "pgbench.parameters".to_owned(),
                format!("-s {SCALE} -T {SECONDS} -c {CLIENTS} -j {THREADS}, unix socket"),
            ),
        ]))
    }
}

impl Drop for Pgbench {
    fn drop(&mut self) {
        if !self.work.as_os_str().is_empty() {
            self.stop();
        }
    }
}

impl Workload for Pgbench {
    fn name(&self) -> &'static str {
        "pgbench"
    }
    fn kind(&self) -> Kind {
        Kind::P7
    }
    fn metric(&self) -> Metric {
        Metric {
            name: "tps".into(),
            unit: "tx/s".into(),
            direction: Direction::HigherIsBetter,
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
        self.stop();
        user_dir(&self.logs(), true).map_err(anyhow::Error::msg)?;
        self.start().map_err(anyhow::Error::msg)
    }
    fn run(&mut self) -> Result<Measurement> {
        let report = self.work.join("pgbench.out");
        let (sock, seconds) = (self.sock(), SECONDS.to_string());
        let (clients, threads) = (CLIENTS.to_string(), THREADS.to_string());
        // `-l` writes `pgbench_log.<pid>[.<thread>]` into the working directory.
        timed(
            &[
                "pgbench", "-h", &sock, "-T", &seconds, "-c", &clients, "-j", &threads, "-l",
                DATABASE,
            ],
            &self.logs(),
            &report,
        )?;
        let stdout =
            fs::read_to_string(&report).with_context(|| format!("reading {}", report.display()))?;
        let tps = parse_tps(&stdout).context("pgbench printed no tps line")?;
        let mut log = String::new();
        for entry in fs::read_dir(self.logs()).context("listing the transaction logs")? {
            log.push_str(&fs::read_to_string(entry?.path()).unwrap_or_default());
        }
        let p95 = p95_latency_ms(&log).context("pgbench wrote no transaction log")?;
        Ok(Measurement {
            value: tps,
            extra: BTreeMap::from([("p95_ms".to_owned(), p95)]),
        })
    }
}
