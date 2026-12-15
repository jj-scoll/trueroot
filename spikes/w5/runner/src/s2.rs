//! S2: an `iter/task` program loads through aya 0.16 and reads `TASK_LINEAGE`.
//!
//! Part A uses the spike object's own (empty) task-storage map and seeds
//! one row. Part B (`--daemon`) starts the real daemon, points the spike
//! object's `TASK_LINEAGE` at the daemon's pin and compares the iterator's
//! view of one agent session with `/proc`.

use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use aya::Ebpf;
use aya::maps::{Array, Map};
use aya::programs::Iter;
use trueroot::task_storage::TaskStorageMap;
use trueroot_common::{SessionRef, TaskLineage};

use crate::{banner, load, raw_btf, stat_fields, verdict};

const LINEAGE_PIN: &str = "/sys/fs/bpf/trueroot/maps/TASK_LINEAGE";
const AGENT: &str = "/usr/local/bin/lt-agent";
const CATALOGUE: &str = r#"
search_paths = ["/usr/local/bin", "/usr/bin"]

[[entry]]
id = "lt-agent"
tags = ["AGENT"]
exe = ["lt-agent"]
"#;

#[derive(Debug)]
struct Rec {
    pid: u32,
    tgid: u32,
    start_ns: u64,
    exit_state: u32,
    tags: u32,
    session_tgid: u32,
    session_start_ns: u64,
}

const REC_LEN: usize = 40;

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_ne_bytes(b[o..o + 4].try_into().expect("4 bytes"))
}

fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_ne_bytes(b[o..o + 8].try_into().expect("8 bytes"))
}

/// One pass of the iterator: attach, read the seq file to EOF, decode.
fn iterate(bpf: &mut Ebpf) -> Result<Vec<Rec>> {
    let p: &mut Iter = bpf
        .program_mut("w5_iter_task")
        .context("program")?
        .try_into()?;
    let id = p
        .attach()
        .context("attaching the iterator (bpf_link_create)")?;
    let link = p.take_link(id)?;
    let mut f = link.into_file().context("bpf_iter_create")?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).context("reading the iterator")?;
    if buf.len() % REC_LEN != 0 {
        bail!(
            "iterator output is {} bytes, not a multiple of {REC_LEN}",
            buf.len()
        );
    }
    Ok(buf
        .chunks(REC_LEN)
        .map(|c| Rec {
            pid: u32_at(c, 0),
            tgid: u32_at(c, 4),
            start_ns: u64_at(c, 8),
            exit_state: u32_at(c, 16),
            tags: u32_at(c, 20),
            session_tgid: u32_at(c, 24),
            session_start_ns: u64_at(c, 32),
        })
        .collect())
}

fn stats(bpf: &Ebpf) -> Result<String> {
    let m: Array<_, u64> = Array::try_from(bpf.map("S2_STATS").context("S2_STATS")?)?;
    Ok(format!(
        "tasks visited {}, with storage {}, seq_write failures {}",
        m.get(&0, 0)?,
        m.get(&1, 0)?,
        m.get(&2, 0)?
    ))
}

fn load_iter(bpf: &mut Ebpf) -> Result<bool> {
    let btf = aya::Btf::from_sys_fs()?;
    let p: &mut Iter = bpf
        .program_mut("w5_iter_task")
        .context("program")?
        .try_into()?;
    Ok(verdict("w5_iter_task (iter/task)", p.load("task", &btf)))
}

fn pidfd_open(pid: u32) -> Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    // SAFETY: plain syscall; the result is checked.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        bail!("pidfd_open({pid}): {}", std::io::Error::last_os_error());
    }
    // SAFETY: a fresh fd this process owns.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as i32) })
}

fn part_a() -> Result<()> {
    println!("--- part A: spike-owned TASK_LINEAGE map, one seeded row");
    let mut bpf = load(&[])?;
    if !load_iter(&mut bpf)? {
        return Ok(());
    }
    let me = std::process::id();
    let Some(Map::Unsupported(data)) = bpf.take_map("TASK_LINEAGE") else {
        bail!("TASK_LINEAGE is not an aya-unsupported map");
    };
    let storage = TaskStorageMap::new(data);
    let pidfd = pidfd_open(me)?;
    let seeded = TaskLineage {
        tags: 1,
        orphan_of: 0,
        child_tags: 0,
        parent_tgid_at_fork: 0,
        agent_session: SessionRef {
            root_tgid: me,
            _pad: 0,
            root_start_ns: 42,
        },
        pkg_session: SessionRef {
            root_tgid: 0,
            _pad: 0,
            root_start_ns: 0,
        },
    };
    storage
        .insert(pidfd.as_raw_fd(), &seeded)
        .context("seeding own task storage from userspace")?;
    let recs = iterate(&mut bpf)?;
    println!(
        "  runner pid {me}; iterator returned {} record(s):",
        recs.len()
    );
    for r in &recs {
        println!("    {r:?}");
    }
    println!("  {}", stats(&bpf)?);
    Ok(())
}

/// Every live pid whose ancestor chain (by `/proc` ppid) reaches `root`.
fn descendants(root: u32) -> BTreeSet<u32> {
    let mut ppid = std::collections::BTreeMap::new();
    for e in fs::read_dir("/proc").into_iter().flatten().flatten() {
        if let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok())
            && let Some(f) = stat_fields(pid)
            && let Some(pp) = f.get(1).and_then(|s| s.parse::<u32>().ok())
        {
            ppid.insert(pid as u32, pp);
        }
    }
    let mut out = BTreeSet::from([root]);
    loop {
        let before = out.len();
        for (pid, pp) in &ppid {
            if out.contains(pp) {
                out.insert(*pid);
            }
        }
        if out.len() == before {
            return out;
        }
    }
}

struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn part_b() -> Result<()> {
    println!("--- part B: the daemon's pinned TASK_LINEAGE");
    fs::create_dir_all("/etc/trueroot")?;
    fs::write("/etc/trueroot/config.toml", "")?;
    fs::write("/etc/trueroot/catalogue.toml", CATALOGUE)?;
    let _ = fs::remove_file(AGENT);
    fs::copy("/bin/sh", AGENT).context("installing the agent fixture")?;
    let _ = fs::remove_file("/run/trueroot/status.json");

    let daemon = Kill(
        Command::new("/usr/local/bin/trueroot")
            .args(["daemon", "--config", "/etc/trueroot/config.toml"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("spawning the daemon")?,
    );
    let deadline = Instant::now() + Duration::from_secs(60);
    while !(fs::exists("/run/trueroot/status.json")? && fs::exists(LINEAGE_PIN)?) {
        if Instant::now() > deadline {
            bail!("daemon not ready after 60 s");
        }
        sleep(Duration::from_millis(200));
    }
    sleep(Duration::from_secs(3));
    let status = fs::read_to_string("/run/trueroot/status.json").unwrap_or_default();
    let tier = status
        .split("\"tier\"")
        .nth(1)
        .map(|s| s.chars().take(12).collect::<String>())
        .unwrap_or_default();
    println!("  daemon pid {} up; status.json tier{tier}", daemon.0.id());

    // An agent session: the catalogue tags lt-agent AGENT. Three sleeps, one
    // of them a grandchild. Plus an untagged control process.
    let agent = Kill(
        Command::new(AGENT)
            .args(["-c", "sleep 300 & sleep 300 & (sleep 300 & wait) & wait"])
            .stdin(Stdio::null())
            .spawn()
            .context("spawning the agent")?,
    );
    let control = Kill(Command::new("/bin/sleep").arg("300").spawn()?);
    sleep(Duration::from_secs(2));
    let root = agent.0.id();
    let expected = descendants(root);

    let mut bpf = load(&[("TASK_LINEAGE", LINEAGE_PIN)])?;
    if !load_iter(&mut bpf)? {
        return Ok(());
    }
    let t0 = Instant::now();
    let recs = iterate(&mut bpf)?;
    let took = t0.elapsed();
    println!(
        "  iterator pass took {took:?}; {} record(s) with storage; {}",
        recs.len(),
        stats(&bpf)?
    );
    let session: Vec<&Rec> = recs.iter().filter(|r| r.session_tgid == root).collect();
    println!("  agent root pid {root}; records whose agent_session.root_tgid == {root}:");
    for r in &session {
        let ticks = stat_fields(r.pid as i32)
            .and_then(|f| f.get(19).cloned())
            .unwrap_or_else(|| "?".into());
        println!(
            "    pid {} tgid {} tags {:#x} exit_state {} start_ns {} (/10^7 = {}; /proc starttime ticks {ticks}) session_start_ns {}",
            r.pid,
            r.tgid,
            r.tags,
            r.exit_state,
            r.start_ns,
            r.start_ns / 10_000_000,
            r.session_start_ns
        );
    }
    let got: BTreeSet<u32> = session.iter().map(|r| r.pid).collect();
    println!("  /proc descendants of {root}: {expected:?}");
    println!("  iterator session members:   {got:?}");
    println!("  sets equal: {}", got == expected);
    let c = control.0.id();
    println!(
        "  untagged control pid {c}: in iterator output at all: {}",
        recs.iter().any(|r| r.pid == c)
    );
    println!(
        "  other records (not this session): {}",
        recs.len() - session.len()
    );
    // The sleeps hold the caller's stdout open; do not leave them behind.
    for pid in &expected {
        // SAFETY: signalling the fixture processes this function started.
        unsafe { libc::kill(*pid as i32, libc::SIGKILL) };
    }
    Ok(())
}

pub fn run(with_daemon: bool) -> Result<()> {
    banner("S2: iter/task through aya 0.16 reading TASK_LINEAGE");
    let btf = raw_btf()?;
    for (s, m) in [
        ("bpf_iter__task", "meta"),
        ("bpf_iter__task", "task"),
        ("bpf_iter_meta", "seq"),
    ] {
        match btf.offset(s, m) {
            Ok(o) => println!("kernel BTF: {s}.{m} at offset {o}"),
            Err(e) => println!("kernel BTF: {s}.{m}: {e}"),
        }
    }
    part_a()?;
    if with_daemon {
        let r = part_b();
        // The daemon is SIGKILLed by its guard; drop its pins so nothing of
        // it stays attached in the guest.
        let _ = fs::remove_dir_all("/sys/fs/bpf/trueroot");
        r?;
    }
    Ok(())
}
