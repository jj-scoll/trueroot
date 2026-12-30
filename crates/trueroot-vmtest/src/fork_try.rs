//! `helper fork-try <addr:port> <key> <library>`: what a child that never
//! execs may do.
//!
//! Maps `library` as code, so that the process runs foreign code if somebody
//! other than root can write that file. Then it forks, and the child
//! connects to `addr` and opens `key` for reading. Prints
//! `<child pid> <errno of the connect> <errno of the open> <errno of the
//! parent's own open>`, 0 for what was let through. Both processes stay
//! until stdin ends, so that their lineage can be read.

use std::ffi::CString;
use std::fs::File;
use std::io::{Error, Read, Result, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::process::ExitCode;

pub fn cli(addr: &str, key: &str, library: &str) -> ExitCode {
    match run(addr, key, library) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("trueroot-vmtest: fork-try: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(addr: &str, key: &str, library: &str) -> Result<()> {
    let addr: SocketAddr = addr.parse().map_err(Error::other)?;
    let key = CString::new(key)?;
    let library = File::open(library)?;
    // SAFETY: a new private mapping of an open file, never read or run.
    let code = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_EXEC,
            libc::MAP_PRIVATE,
            library.as_raw_fd(),
            0,
        )
    };
    if code == libc::MAP_FAILED {
        return Err(Error::last_os_error());
    }
    let mut pipe = [0; 2];
    // SAFETY: `pipe` holds two ints.
    if unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: this process has one thread.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        // SAFETY: plain system calls; the array outlives the write.
        unsafe {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            let got = [errno(TcpStream::connect(addr)), open(&key)];
            libc::write(pipe[1], got.as_ptr().cast(), size_of_val(&got));
            loop {
                libc::pause();
            }
        }
    }
    if pid < 0 {
        return Err(Error::last_os_error());
    }
    let mut got = [-1i32; 2];
    // SAFETY: `got` is as long as the read; the child writes it in one go.
    unsafe {
        libc::close(pipe[1]);
        libc::read(pipe[0], got.as_mut_ptr().cast(), size_of_val(&got));
    }
    println!("{pid} {} {} {}", got[0], got[1], open(&key));
    std::io::stdout().flush()?;
    let _ = std::io::stdin().read(&mut [0]);
    // SAFETY: the child this process forked and has not waited for.
    unsafe {
        libc::kill(pid, libc::SIGKILL);
        libc::waitpid(pid, std::ptr::null_mut(), 0);
    }
    Ok(())
}

fn errno<T>(r: Result<T>) -> i32 {
    r.err().map_or(0, |e| e.raw_os_error().unwrap_or(-1))
}

fn open(path: &CString) -> i32 {
    // SAFETY: a NUL-terminated path; the descriptor is closed at once.
    unsafe {
        let fd = libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return Error::last_os_error().raw_os_error().unwrap_or(-1);
        }
        libc::close(fd);
    }
    0
}
