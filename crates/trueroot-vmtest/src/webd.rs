//! `trueroot-vmtest webd`: the fake web server of the web-runtime scenarios
//! (`lt-webd`, design 2026-12-04 §6). It mimics php-fpm without a package:
//!
//! - a master that listens on `127.0.0.1:<port>` and **forks** workers,
//!   which never exec;
//! - `--daemonize`: a double fork first, as apache2 and nginx do at start.
//!   The master then waits until it has been reparented before it forks the
//!   workers, so the kernel's orphan check sees the reparenting;
//! - `GET /pid`: the worker answers `worker <pid> master <ppid>`;
//! - `GET /run?cmd=<percent-encoded>`: the worker runs `/bin/sh -c <cmd>`
//!   (PHP's `system()`), waits for it and answers the same line followed by
//!   the command's stdout.
//! - `GET /exec?cmd=<percent-encoded>`: the worker runs the command's
//!   whitespace-separated words as an argument vector, with no shell (PHP's
//!   `proc_open` with an array), and answers the same line followed by the
//!   program's stdout and `lt-rc=<code>` (`spawn failed: <error>` when the
//!   exec fails).
//! - `GET /include?path=<percent-encoded>`: the worker itself reads the
//!   file (PHP's `include`, no exec) and answers the same line followed by
//!   `read <n> bytes`; the contents are not echoed.
//! - `GET /upload?path=<percent-encoded>`: the worker itself creates or
//!   truncates the file and writes [`UPLOAD_BODY`] (an upload handler, no
//!   exec), answering the same line followed by `wrote <n> bytes`.
//!
//! `--pidfile <path>` gets the master's pid once it listens. Workers die
//! with the master (`PR_SET_PDEATHSIG`).

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, ExitCode, Stdio};
use std::thread::sleep;
use std::time::Duration;

const WORKERS: usize = 2;

/// What `/upload` writes.
pub const UPLOAD_BODY: &str = "lt-upload\n";

pub fn cli(args: &[String]) -> ExitCode {
    let mut port = None;
    let mut daemonize = false;
    let mut pidfile = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--port" => port = it.next().and_then(|p| p.parse::<u16>().ok()),
            "--daemonize" => daemonize = true,
            "--pidfile" => pidfile = it.next().cloned(),
            _ => {
                eprintln!("webd: unknown argument {a:?}");
                return ExitCode::from(2);
            }
        }
    }
    let Some(port) = port else {
        eprintln!("usage: trueroot-vmtest webd --port <n> [--daemonize] [--pidfile <path>]");
        return ExitCode::from(2);
    };
    if daemonize {
        // SAFETY: this process is single-threaded here; each side of the
        // fork only calls async-signal-safe functions before `_exit`/return.
        unsafe {
            match libc::fork() {
                -1 => return ExitCode::FAILURE,
                0 => {}
                _ => libc::_exit(0),
            }
            libc::setsid();
            let first = libc::getpid();
            match libc::fork() {
                -1 => libc::_exit(1),
                0 => {}
                _ => libc::_exit(0),
            }
            // Fork workers only once reparented (to init or a subreaper).
            while libc::getppid() == first {
                sleep(Duration::from_millis(10));
            }
        }
    }
    match serve(port, pidfile.as_deref()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("webd: {e}");
            ExitCode::FAILURE
        }
    }
}

fn serve(port: u16, pidfile: Option<&str>) -> io::Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    for _ in 0..WORKERS {
        // SAFETY: the master is single-threaded; the child only serves.
        match unsafe { libc::fork() } {
            -1 => return Err(io::Error::last_os_error()),
            0 => {
                // SAFETY: plain prctl; the worker dies with the master.
                unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) };
                worker(&listener);
            }
            _ => {}
        }
    }
    if let Some(p) = pidfile {
        std::fs::write(p, format!("{}\n", std::process::id()))?;
    }
    loop {
        // SAFETY: plain wait(2); the master only reaps.
        if unsafe { libc::wait(std::ptr::null_mut()) } < 0 {
            sleep(Duration::from_secs(1));
        }
    }
}

fn worker(listener: &TcpListener) -> ! {
    loop {
        if let Ok((s, _)) = listener.accept() {
            let _ = handle(s);
        }
    }
}

fn handle(mut s: TcpStream) -> io::Result<()> {
    let mut line = String::new();
    BufReader::new(&s).read_line(&mut line)?;
    let target = line.split_whitespace().nth(1).unwrap_or("");
    // SAFETY: getppid has no arguments.
    let mut body = format!("worker {} master {}\n", std::process::id(), unsafe {
        libc::getppid()
    });
    if let Some(cmd) = target.strip_prefix("/run?cmd=") {
        let out = Command::new("/bin/sh")
            .arg("-c")
            .arg(decode(cmd))
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()?;
        body.push_str(&String::from_utf8_lossy(&out.stdout));
    } else if let Some(cmd) = target.strip_prefix("/exec?cmd=") {
        let cmd = decode(cmd);
        let mut words = cmd.split_whitespace();
        let out = Command::new(words.next().unwrap_or(""))
            .args(words)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output();
        match out {
            Ok(o) => {
                body.push_str(&String::from_utf8_lossy(&o.stdout));
                body.push_str(&format!("lt-rc={}\n", o.status.code().unwrap_or(-1)));
            }
            Err(e) => body.push_str(&format!("spawn failed: {e}\n")),
        }
    } else if let Some(path) = target.strip_prefix("/include?path=") {
        match std::fs::read(decode(path)) {
            Ok(b) => body.push_str(&format!("read {} bytes\n", b.len())),
            Err(e) => body.push_str(&format!("read failed: {e}\n")),
        }
    } else if let Some(path) = target.strip_prefix("/upload?path=") {
        body.push_str(&upload(&decode(path)));
    } else if target != "/pid" {
        return s.write_all(b"HTTP/1.0 404 Not Found\r\n\r\n");
    }
    write!(
        s,
        "HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// `/upload`'s answer: the worker writes [`UPLOAD_BODY`] to `path`.
fn upload(path: &str) -> String {
    match std::fs::write(path, UPLOAD_BODY) {
        Ok(()) => format!("wrote {} bytes\n", UPLOAD_BODY.len()),
        Err(e) => format!("write failed: {e}\n"),
    }
}

/// Percent-decoding of a query value.
fn decode(v: &str) -> String {
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = b
            .get(i + 1..i + 3)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (b[i], hex) {
            (b'%', Some(x)) => {
                out.push(x);
                i += 3;
            }
            (b'+', _) => {
                out.push(b' ');
                i += 1;
            }
            (c, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Percent-encoding of every byte but ASCII alphanumerics.
pub fn encode(v: &str) -> String {
    v.bytes()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                (c as char).to_string()
            } else {
                format!("%{c:02X}")
            }
        })
        .collect()
}

/// `GET <path>` against a webd on `port`: the response body.
pub fn get(port: u16, path: &str) -> io::Result<String> {
    let mut s = TcpStream::connect(("127.0.0.1", port))?;
    s.set_read_timeout(Some(Duration::from_secs(60)))?;
    write!(s, "GET {path} HTTP/1.0\r\n\r\n")?;
    let mut resp = String::new();
    s.read_to_string(&mut resp)?;
    let (head, body) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
    if !head.starts_with("HTTP/1.0 200") {
        return Err(io::Error::other(format!("webd answered {head:?}")));
    }
    Ok(body.to_owned())
}

/// `(worker, master)` from a body's first line.
pub fn pids(body: &str) -> Option<(u32, u32)> {
    let mut w = body.lines().next()?.split_whitespace();
    match (w.next()?, w.next()?, w.next()?, w.next()?) {
        ("worker", p, "master", m) => Some((p.parse().ok()?, m.parse().ok()?)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_then_decode_is_identity() {
        let cmd = "echo ===; id; echo '###' & exit 0";
        assert_eq!(decode(&encode(cmd)), cmd);
    }

    #[test]
    fn upload_writes_the_marker_and_reports_failure() {
        let dir = std::env::temp_dir().join(format!("lt-webd-upload-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("zz.php");
        assert_eq!(upload(&f.display().to_string()), "wrote 10 bytes\n");
        assert_eq!(std::fs::read_to_string(&f).unwrap(), UPLOAD_BODY);
        let missing = dir.join("no/such/dir/x");
        assert!(upload(&missing.display().to_string()).starts_with("write failed: "));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn pids_parses_the_first_line() {
        assert_eq!(pids("worker 12 master 7\nuid=0\n"), Some((12, 7)));
        assert_eq!(pids("nope"), None);
    }
}
