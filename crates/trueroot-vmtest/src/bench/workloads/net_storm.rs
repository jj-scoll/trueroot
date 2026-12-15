//! K-NET-3 (`docs/spikes/k-net-3.md`): a loopback storm in three phases,
//! for the cost of a host-wide `cgroup_skb/egress` program per skb.
//!
//! - `a`: TCP ping-pong, `rtts` round trips of 1 byte with `TCP_NODELAY`
//!   (skb-bound, no GSO);
//! - `b`: one connected UDP socket, `sends` sends of 64 bytes to a sink;
//! - `c`: the same with unconnected `sendto`.
//!
//! The sink never reads: once its receive buffer is full the kernel drops
//! at the receiving socket, after the egress and ingress hooks ran. The
//! value is the wall time of the three phases together; each phase's time
//! is in `extra`.
//!
//! After the timed phases, when any trueroot program is loaded, the phases
//! run again at `1 / STATS_DIVISOR` of the counts with BPF run-time
//! statistics on (`BPF_ENABLE_STATS`), and the mean `run_time_ns / run_cnt`
//! of each program in [`WATCHED`] per phase goes into `extra`. Statistics
//! are off during the timed phases: they add two clock reads per program
//! run, which would inflate the wall times of the arms with programs.
//!
//! Only selected by name: not in the `all` or `calibration` groups.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::Command;
use std::thread;
use std::time::Instant;

use anyhow::{Context, Result, anyhow, ensure};
use aya::programs::loaded_programs;
use aya::sys::{Stats, enable_stats};
use aya_obj::generated::bpf_prog_type;

use crate::bench::result::{Kind, Metric};
use crate::bench::runner::{DriverKind, Measurement, Workload};
use crate::bench::stats::Direction;
use crate::scenarios::LEGS;

/// The programs whose run-time statistics are read, by kernel name.
pub const WATCHED: &[&str] = &[
    "trueroot_udpout",
    "trueroot_dnsin",
    "trueroot_send4",
    "trueroot_conn4",
];

/// The statistics pass runs this fraction of the timed counts.
const STATS_DIVISOR: u32 = 4;

const PAYLOAD: [u8; 64] = [0x5a; 64];

/// `run_time_ns` and `run_cnt` of one program at one instant.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProgStat {
    pub ns: u64,
    pub runs: u64,
}

/// Mean ns per run between two readings of one program; `None` when it did
/// not run, or a counter went backwards (the program was replaced).
pub fn ns_per_run(before: ProgStat, after: ProgStat) -> Option<f64> {
    let runs = after.runs.checked_sub(before.runs).filter(|&r| r > 0)?;
    let ns = after.ns.checked_sub(before.ns)?;
    #[allow(clippy::cast_precision_loss)]
    Some(ns as f64 / runs as f64)
}

/// The statistics of the loaded programs named in [`WATCHED`], by name.
fn read_stats() -> Result<BTreeMap<&'static str, ProgStat>> {
    read_stats_of(WATCHED)
}

/// The statistics of the loaded programs named in `watched` (kernel
/// names), by name; a program not loaded is absent.
pub fn read_stats_of<'a>(watched: &[&'a str]) -> Result<BTreeMap<&'a str, ProgStat>> {
    let mut out = BTreeMap::new();
    for info in loaded_programs() {
        let info = match info {
            Ok(info) => info,
            // A program unloaded between listing and reading.
            Err(aya::programs::ProgramError::SyscallError(e))
                if e.io_error.kind() == std::io::ErrorKind::NotFound =>
            {
                continue;
            }
            Err(e) => return Err(e).context("listing loaded BPF programs"),
        };
        let Some(name) = watched.iter().find(|n| n.as_bytes() == info.name()) else {
            continue;
        };
        let s: &mut ProgStat = out.entry(*name).or_default();
        s.ns += u64::try_from(info.run_time().as_nanos()).unwrap_or(u64::MAX);
        s.runs += info.run_count();
    }
    Ok(out)
}

/// Whether any loaded program's name starts with `trueroot_`.
fn any_trueroot_program() -> bool {
    loaded_programs()
        .filter_map(Result::ok)
        .any(|i| i.name().starts_with(b"trueroot_"))
}

/// What else runs per packet on this leg: the loaded `cgroup_skb` programs
/// that are not trueroot's (systemd's `sd_fw_egress` turns the egress
/// dispatch on before trueroot does), and `bpftool cgroup tree` if present.
fn egress_context() -> String {
    let others: Vec<String> = loaded_programs()
        .filter_map(Result::ok)
        .filter(|i| i.program_type() == bpf_prog_type::BPF_PROG_TYPE_CGROUP_SKB)
        .filter(|i| !i.name().starts_with(b"trueroot_"))
        .map(|i| String::from_utf8_lossy(i.name()).into_owned())
        .collect();
    let tree = Command::new("bpftool")
        .args(["cgroup", "tree", "/sys/fs/cgroup"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map_or_else(
            || "bpftool absent".to_owned(),
            |o| {
                let text = String::from_utf8_lossy(&o.stdout);
                let egress = text
                    .lines()
                    .filter(|l| l.contains("cgroup_inet_egress"))
                    .count();
                format!("bpftool: {egress} egress attachment(s)")
            },
        );
    format!("non-trueroot cgroup_skb programs loaded: {others:?}; {tree}")
}

/// Phase `a`: `n` 1-byte round trips over loopback TCP with `TCP_NODELAY`.
/// Only the loop is timed.
fn tcp_ping_pong(n: u32) -> Result<f64> {
    let listener = TcpListener::bind("127.0.0.1:0").context("binding the TCP listener")?;
    let addr = listener.local_addr()?;
    let server = thread::spawn(move || -> Result<()> {
        let (mut s, _) = listener.accept().context("accepting")?;
        s.set_nodelay(true)?;
        let mut b = [0u8; 1];
        loop {
            match s.read(&mut b)? {
                0 => return Ok(()),
                _ => s.write_all(&b)?,
            }
        }
    });
    let mut c = TcpStream::connect(addr).context("connecting")?;
    c.set_nodelay(true)?;
    let mut b = [0u8; 1];
    let started = Instant::now();
    for _ in 0..n {
        c.write_all(&b)?;
        c.read_exact(&mut b)?;
    }
    let wall = started.elapsed().as_secs_f64();
    drop(c);
    server
        .join()
        .map_err(|_| anyhow!("the TCP echo thread panicked"))??;
    Ok(wall)
}

/// Phases `b` (`connected`) and `c`: `n` 64-byte UDP sends to a sink that
/// never reads. Only the loop is timed.
fn udp_sends(n: u32, connected: bool) -> Result<f64> {
    let sink = UdpSocket::bind("127.0.0.1:0").context("binding the UDP sink")?;
    let to: SocketAddr = sink.local_addr()?;
    let s = UdpSocket::bind("127.0.0.1:0").context("binding the UDP sender")?;
    if connected {
        s.connect(to).context("connecting the UDP sender")?;
    }
    let started = Instant::now();
    for _ in 0..n {
        let sent = if connected {
            s.send(&PAYLOAD)
        } else {
            s.send_to(&PAYLOAD, to)
        }
        .context("sending")?;
        ensure!(sent == PAYLOAD.len(), "short UDP send: {sent}");
    }
    Ok(started.elapsed().as_secs_f64())
}

pub struct NetStorm {
    pub rtts: u32,
    pub sends: u32,
}

impl Default for NetStorm {
    /// The counts of the design's measurement plan (section 7).
    fn default() -> Self {
        Self {
            rtts: 200_000,
            sends: 2_000_000,
        }
    }
}

impl NetStorm {
    /// The three timed phases in order; `each(phase, wall seconds)`.
    fn phases(&self, mut each: impl FnMut(&str, f64)) -> Result<f64> {
        let mut total = 0.0;
        for (phase, wall) in [
            ("a", tcp_ping_pong(self.rtts)),
            ("b", udp_sends(self.sends, true)),
            ("c", udp_sends(self.sends, false)),
        ] {
            let wall = wall.with_context(|| format!("phase {phase}"))?;
            each(phase, wall);
            total += wall;
        }
        Ok(total)
    }

    /// The statistics pass: per phase and watched program, `ns` per run
    /// and `runs`, into `extra`.
    fn stats_pass(&self, extra: &mut BTreeMap<String, f64>) -> Result<()> {
        let _on = enable_stats(Stats::RunTime).context("BPF_ENABLE_STATS")?;
        let (rtts, sends) = (self.rtts / STATS_DIVISOR, self.sends / STATS_DIVISOR);
        let mut record = |phase: &str, run: &dyn Fn() -> Result<f64>| -> Result<()> {
            let before = read_stats()?;
            run()?;
            let after = read_stats()?;
            for (name, a) in &after {
                let b = before.get(name).copied().unwrap_or_default();
                let short = name.trim_start_matches("trueroot_");
                if let Some(ns) = ns_per_run(b, *a) {
                    extra.insert(format!("{phase}_{short}_ns"), ns);
                    #[allow(clippy::cast_precision_loss)]
                    extra.insert(format!("{phase}_{short}_runs"), (a.runs - b.runs) as f64);
                }
            }
            Ok(())
        };
        record("a", &|| tcp_ping_pong(rtts))?;
        record("b", &|| udp_sends(sends, true))?;
        record("c", &|| udp_sends(sends, false))?;
        Ok(())
    }
}

impl Workload for NetStorm {
    fn name(&self) -> &'static str {
        "net_storm"
    }
    fn kind(&self) -> Kind {
        Kind::Calibration
    }
    fn metric(&self) -> Metric {
        Metric {
            name: "wall".into(),
            unit: "s".into(),
            direction: Direction::LowerIsBetter,
        }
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
    fn in_groups(&self) -> bool {
        false
    }
    fn prepare(&mut self) -> Result<BTreeMap<String, String>, String> {
        let stats = std::fs::read_to_string("/proc/sys/kernel/bpf_stats_enabled")
            .map_err(|e| format!("reading bpf_stats_enabled: {e}"))?;
        if stats.trim() != "0" {
            return Err(format!(
                "kernel.bpf_stats_enabled is {}: the timed phases would carry its cost",
                stats.trim()
            ));
        }
        Ok(BTreeMap::from([
            (
                "net_storm".to_owned(),
                format!(
                    "loopback: a {} TCP 1-byte RTTs, b {} connected UDP sends, c {} sendto; \
                     stats pass at 1/{STATS_DIVISOR}",
                    self.rtts, self.sends, self.sends
                ),
            ),
            ("net_storm_egress_context".to_owned(), egress_context()),
        ]))
    }
    fn reset(&mut self) -> Result<()> {
        Ok(())
    }
    fn run(&mut self) -> Result<Measurement> {
        let mut extra = BTreeMap::new();
        let total = self.phases(|phase, wall| {
            extra.insert(format!("{phase}_wall_s"), wall);
        })?;
        let per = |n: u32| f64::from(n.max(1));
        extra.insert(
            "a_us_per_rtt".into(),
            extra["a_wall_s"] * 1e6 / per(self.rtts),
        );
        extra.insert(
            "b_ns_per_send".into(),
            extra["b_wall_s"] * 1e9 / per(self.sends),
        );
        extra.insert(
            "c_ns_per_send".into(),
            extra["c_wall_s"] * 1e9 / per(self.sends),
        );
        if any_trueroot_program() {
            self.stats_pass(&mut extra)?;
        }
        Ok(Measurement {
            value: total,
            extra,
        })
    }
}
