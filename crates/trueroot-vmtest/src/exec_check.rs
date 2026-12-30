//! Helpers that ask the kernel whether it would run a file: `execveat` with
//! `AT_EXECVE_CHECK` (Linux 6.14), which answers 0 and runs nothing. An older
//! kernel answers `EINVAL`.
//!
//! - `helper exec-check <file> <n>`: execs `file`, which has to fail, and asks
//!   for the same file `n` times. Prints the errno of the last answer.
//! - `<argument> helper own-check`: writes over its own arguments, then asks
//!   for its own file a few times with a pause before each. Prints `r`.
//!
//! Both stay until stdin ends.

use std::ffi::{CStr, CString};
use std::io::{Error, Read, Result};
use std::process::ExitCode;
use std::time::Duration;

const AT_EXECVE_CHECK: libc::c_int = 0x10000;
/// Other processes on the CPU run in the pauses, and leave the programs that
/// this one preempted them in.
const OWN_CHECKS: usize = 20;
const PAUSE: Duration = Duration::from_millis(2);

pub fn cli(file: &str, n: &str) -> ExitCode {
    let (Ok(file), Ok(n)) = (CString::new(file), n.parse()) else {
        return ExitCode::FAILURE;
    };
    stay(&after_failed_exec(&file, n).to_string())
}

/// Execs `file`, which has to fail, then asks for it `n` times. The last
/// answer.
pub fn after_failed_exec(file: &CStr, n: u32) -> i32 {
    let argv = [file.as_ptr(), std::ptr::null()];
    // SAFETY: `argv` is a null-terminated array of C strings.
    unsafe { libc::execv(file.as_ptr(), argv.as_ptr()) };
    (0..n).fold(0, |_, _| check(file))
}

pub fn own_check() -> ExitCode {
    if let Err(e) = overwrite_arguments() {
        return stay(&format!("overwriting the arguments: {e}"));
    }
    for _ in 0..OWN_CHECKS {
        std::thread::sleep(PAUSE);
        check(c"/proc/self/exe");
    }
    stay("r")
}

fn stay(say: &str) -> ExitCode {
    println!("{say}");
    let _ = std::io::stdin().read_to_end(&mut Vec::new());
    ExitCode::SUCCESS
}

/// 0, or the errno.
fn check(file: &CStr) -> i32 {
    let argv = [file.as_ptr(), std::ptr::null()];
    let envp = [std::ptr::null::<libc::c_char>()];
    // SAFETY: null-terminated arrays of C strings that outlive the call.
    let r = unsafe {
        libc::syscall(
            libc::SYS_execveat,
            libc::AT_FDCWD,
            file.as_ptr(),
            argv.as_ptr(),
            envp.as_ptr(),
            AT_EXECVE_CHECK,
        )
    };
    match r {
        0 => 0,
        _ => Error::last_os_error().raw_os_error().unwrap_or(-1),
    }
}

/// Every argument after the first becomes a row of `x`.
fn overwrite_arguments() -> Result<()> {
    // `arg_start` and `arg_end` are fields 48 and 49, and the text after the
    // name starts with field 3.
    let stat = std::fs::read_to_string("/proc/self/stat")?;
    let fields = stat.rsplit_once(')').map_or("", |(_, rest)| rest);
    let mut ends = fields
        .split_whitespace()
        .skip(48 - 3)
        .map(str::parse::<usize>);
    let (Some(Ok(start)), Some(Ok(end))) = (ends.next(), ends.next()) else {
        return Err(Error::other(format!("no arguments in {stat:?}")));
    };
    let mut past_first = false;
    for at in start..end {
        let byte = at as *mut u8;
        // SAFETY: the kernel put the arguments there, in memory of this
        // process that can be written; nothing holds a reference to them.
        unsafe {
            if byte.read_volatile() == 0 {
                past_first = true;
            } else if past_first {
                byte.write_volatile(b'x');
            }
        }
    }
    Ok(())
}
