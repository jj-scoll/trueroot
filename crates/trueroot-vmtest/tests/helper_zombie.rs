//! `trueroot-vmtest helper zombie -- <cmd>`: `cmd` runs holding exactly one
//! zombie child, whatever the shell that started it (bash reaps a
//! `true &` child that exits before the shell's `exec`).

use std::fs;
use std::process::Command;
use std::thread::sleep;
use std::time::{Duration, Instant};

/// `pid`'s (state, ppid) from `/proc/<pid>/stat`.
fn stat(pid: u32) -> Option<(char, u32)> {
    let st = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let mut f = st[st.rfind(')')? + 1..].split_ascii_whitespace();
    let state = f.next()?.chars().next()?;
    Some((state, f.next()?.parse().ok()?))
}

/// The states of `pid`'s children.
fn children(pid: u32) -> Vec<char> {
    fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .filter_map(stat)
        .filter(|&(_, ppid)| ppid == pid)
        .map(|(state, _)| state)
        .collect()
}

#[test]
fn the_command_holds_one_zombie_child() {
    // The test's own child; it ends by itself (no signal is sent).
    let mut child = Command::new(env!("CARGO_BIN_EXE_trueroot-vmtest"))
        .args(["helper", "zombie", "--", "sleep", "2"])
        .spawn()
        .expect("spawning the helper");
    let pid = child.id();
    let deadline = Instant::now() + Duration::from_secs(1);
    let (cmdline, kids) = loop {
        let cmdline = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        let kids = children(pid);
        if (cmdline == b"sleep\x002\x00" && !kids.is_empty()) || Instant::now() > deadline {
            break (cmdline, kids);
        }
        sleep(Duration::from_millis(20));
    };
    let status = child.wait().expect("waiting for the helper");
    assert_eq!(
        String::from_utf8_lossy(&cmdline),
        "sleep\u{0}2\u{0}",
        "the helper did not exec its command (exit {status})"
    );
    assert_eq!(kids, ['Z'], "children of the exec'd command");
    assert!(status.success(), "{status}");
}
