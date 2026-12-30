//! What the daemon itself uses, read from procfs for the coverage event.

use trueroot_events::Resources;

use crate::procfs::Procfs;
use crate::seed::ns_per_tick;

/// `None` when any of it could not be read: a zero would look measured.
pub fn read(proc: &Procfs) -> Option<Resources> {
    let me = std::process::id();
    let text = |name| String::from_utf8(proc.read(me, name).ok()?).ok();
    let fds = proc.open_files(me).ok()? as u64;
    parse(&text("status")?, &text("stat")?, fds, ns_per_tick())
}

/// `fds` counts the descriptor that listed the directory, which is not one
/// of the daemon's.
fn parse(status: &str, stat: &str, fds: u64, ns_per_tick: u64) -> Option<Resources> {
    let kib = |key: &str| {
        let line = status.lines().find_map(|l| l.strip_prefix(key))?;
        let n: u64 = line.trim().strip_suffix(" kB")?.trim().parse().ok()?;
        n.checked_mul(1024)
    };
    // The command name may hold spaces and parentheses; `state` is the
    // first field after it, `utime` and `stime` the 12th and 13th.
    let mut after = stat.rsplit_once(')')?.1.split_ascii_whitespace().skip(11);
    let mut ticks = || after.next()?.parse::<u64>().ok();
    let cpu = ticks()?.checked_add(ticks()?)?;
    Some(Resources {
        anonymous_bytes: kib("RssAnon:")?,
        rss_bytes: kib("VmRSS:")?,
        cpu_time_ms: cpu.saturating_mul(ns_per_tick) / 1_000_000,
        open_files: fds.saturating_sub(1),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS: &str = "Name:\ttrueroot\nVmRSS:\t   71680 kB\nRssAnon:\t   49152 kB\n\
                          RssFile:\t   22528 kB\n";
    const STAT: &str =
        "812 (a) b (c) S 1 812 812 0 -1 4194560 100 0 0 0 100 25 7 9 20 0 12 0 500 1";

    #[test]
    fn parses_memory_time_and_files() {
        assert_eq!(
            parse(STATUS, STAT, 65, 10_000_000),
            Some(Resources {
                anonymous_bytes: 50_331_648,
                rss_bytes: 73_400_320,
                cpu_time_ms: 1_250,
                open_files: 64,
            })
        );
    }

    #[test]
    fn a_missing_part_is_none_and_not_zero() {
        assert_eq!(parse("VmRSS:\t1 kB\n", STAT, 1, 1), None);
        assert_eq!(parse(STATUS, "812 (a) S 1", 1, 1), None);
        assert_eq!(parse(STATUS, "", 1, 1), None);
        assert_eq!(parse("VmRSS:\tx kB\nRssAnon:\t1 kB\n", STAT, 1, 1), None);
    }

    #[test]
    fn reads_this_process() {
        let a = read(&Procfs::mounted().unwrap()).unwrap();
        assert!(a.anonymous_bytes > 0 && a.rss_bytes >= a.anonymous_bytes);
        assert!(a.open_files >= 3, "{}", a.open_files);
    }
}
