//! `trueroot quarantine add` while the owner of the directory keeps swapping
//! the named file for a symlink to another program. Kills only children of
//! this test, which run copies of `sleep` in its own directory.

use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use trueroot::cli::quarantine::add;
use trueroot::config::Config;

fn exchange(a: &Path, b: &Path) {
    let c = |p: &Path| CString::new(p.as_os_str().as_bytes()).unwrap();
    let (a, b) = (c(a), c(b));
    // SAFETY: both paths are NUL-terminated and outlive the call.
    unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            a.as_ptr(),
            libc::AT_FDCWD,
            b.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
}

fn start(bin: &Path) -> Child {
    let c = Command::new(bin).arg("600").spawn().unwrap();
    std::thread::sleep(Duration::from_millis(20));
    c
}

#[test]
fn a_swapped_name_never_kills_the_holders_of_another_file() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let r = tmp.path();
    for d in ["state", "run", "files"] {
        fs::create_dir(r.join(d)).unwrap();
    }
    let cfg = Config {
        state_dir: r.join("state"),
        run_dir: r.join("run"),
        ..Config::default()
    };
    let sleep = [
        "/usr/bin/sleep",
        "/bin/sleep",
        "/run/current-system/sw/bin/sleep",
    ]
    .iter()
    .find(|p| Path::new(p).exists())
    .unwrap();
    let victim_bin = r.join("sleep");
    fs::copy(sleep, &victim_bin).unwrap();
    let mut victim = start(&victim_bin);

    let named = r.join("files/suspect");
    let spare = r.join("files/spare");
    let mut hits = 0;
    // Without the fix about four rounds in ten kill it.
    let rounds = 40;
    for n in 0..rounds {
        let _ = fs::remove_file(&named);
        let _ = fs::remove_file(&spare);
        fs::write(&named, format!("suspect {n}")).unwrap();
        symlink(&victim_bin, &spare).unwrap();
        let stop = AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    exchange(&named, &spare);
                }
            });
            add(&cfg, &named);
            stop.store(true, Ordering::Relaxed);
        });
        if victim.try_wait().unwrap().is_some() {
            hits += 1;
            victim = start(&victim_bin);
        }
    }
    let _ = victim.kill();
    let _ = victim.wait();
    println!("another program was killed in {hits} of {rounds} rounds");
    assert_eq!(
        hits, 0,
        "another program was killed in {hits} of {rounds} rounds"
    );
}
