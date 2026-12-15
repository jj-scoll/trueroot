//! Per-thread CPU, peak RSS and store size, read from `/proc` and the store
//! directory.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

/// One `/proc/<pid>/task/<tid>/stat` line: the thread name (between the first
/// `(` and the last `)`, so names holding either survive) and `utime + stime`
/// (fields 14 and 15) in clock ticks.
pub fn parse_task_stat(line: &str) -> Option<(String, u64)> {
    let name = line.get(line.find('(')? + 1..line.rfind(')')?)?;
    // Field 3 (state) is the first after the name.
    let mut rest = line[line.rfind(')')? + 1..].split_ascii_whitespace();
    let utime: u64 = rest.nth(11)?.parse().ok()?;
    let stime: u64 = rest.next()?.parse().ok()?;
    Some((name.to_owned(), utime + stime))
}

/// Ticks summed by thread name over `<proc_root>/<pid>/task/*/stat`. A thread
/// that vanishes mid-walk is skipped.
pub fn threads_cpu(proc_root: &Path, pid: u32) -> io::Result<BTreeMap<String, u64>> {
    let mut out = BTreeMap::new();
    for entry in fs::read_dir(proc_root.join(pid.to_string()).join("task"))? {
        let Ok(text) = fs::read_to_string(entry?.path().join("stat")) else {
            continue;
        };
        if let Some((name, ticks)) = parse_task_stat(&text) {
            *out.entry(name).or_insert(0) += ticks;
        }
    }
    Ok(out)
}

/// `VmHWM` (peak resident set) from `/proc/<pid>/status`, in kB.
pub fn parse_vm_hwm_kb(status_text: &str) -> Option<u64> {
    status_text
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))?
        .split_ascii_whitespace()
        .next()?
        .parse()
        .ok()
}

/// Per `YYYY-MM-DD`, the size of `events-<day>.db` plus its `-wal` and
/// `-shm` (the store's day files); other files are ignored.
pub fn store_day_bytes(store_dir: &Path) -> io::Result<BTreeMap<String, u64>> {
    let mut out = BTreeMap::new();
    for entry in fs::read_dir(store_dir)? {
        let Ok(name) = entry?.file_name().into_string() else {
            continue;
        };
        let Some(day) = name
            .strip_prefix("events-")
            .and_then(|n| n.strip_suffix(".db"))
            .filter(|d| is_day(d))
        else {
            continue;
        };
        let bytes = ["", "-wal", "-shm"]
            .iter()
            .filter_map(|sfx| fs::metadata(store_dir.join(format!("{name}{sfx}"))).ok())
            .map(|m| m.len())
            .sum();
        out.insert(day.to_owned(), bytes);
    }
    Ok(out)
}

/// `YYYY-MM-DD` by shape.
fn is_day(s: &str) -> bool {
    s.len() == 10
        && s.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b'-',
            _ => b.is_ascii_digit(),
        })
}

/// Clock ticks per second (`sysconf(_SC_CLK_TCK)`), the unit of
/// [`parse_task_stat`]'s ticks.
pub fn clk_tck() -> u64 {
    // SAFETY: sysconf takes no pointers.
    let n = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    u64::try_from(n).ok().filter(|&n| n > 0).unwrap_or(100)
}
