//! `trueroot-vmtest helper fim-op <op> <path> [<path2>]` (W3 Tasks 14 and
//! 16): one change to `path` through raw system calls, so a scenario knows
//! which kernel path the change took.
//!
//! `path` is always the name the change should be reported for; `path2`
//! is the source for `rename-over`, the existing name for `link`, the
//! target for `symlink`, the mode for `chmod` (octal, default `0640`),
//! `uid:gid` for `chown` (default `1234:5678`) and the fifo for
//! `held-fd-write`.
//!
//! - Mounts: `mount-legacy`, `mount-new`, `umount`.
//! - Content ([`CONTENT`]): each writes bytes that differ from the file's
//!   content (`exit 1` if it did not change) and prints `sha256 <hex>` of
//!   the file read back afterwards. `mmap-write` dirties the page after
//!   `close(fd)` and before `munmap`; `fd-pass-write` opens here, passes
//!   the fd to a child forked before the open, which writes and closes
//!   (prints `opener <pid> closer <pid>`); `held-fd-write` opens, prints
//!   `ready`, waits for a byte on the fifo, then writes and closes.
//! - Names: `link`, `symlink`, `unlink`. Attributes: `chmod`, `chown`,
//!   `setxattr`, `removexattr` (`security.trueroot-fim`: file integrity
//!   covers `security.*` only, and setting one needs `CAP_SYS_ADMIN`).
//!
//! Exit 0: performed; 3: the kernel refused the mechanism ([`refusal`]);
//! 1: any other failure.

use std::ffi::CString;
use std::io::{self, Write};
use std::process::ExitCode;

use sha2::{Digest, Sha256};

/// Why an op did not happen.
#[derive(Debug)]
pub struct Fail {
    what: String,
    err: io::Error,
    /// The kernel refused the mechanism itself (exit 3).
    refused: bool,
}

pub fn cli(op: &str, path: &str, arg: Option<&str>) -> ExitCode {
    let mut out = io::stdout();
    match run(op, path, arg, &mut out) {
        Ok(()) => ExitCode::SUCCESS,
        Err(f) => {
            eprintln!("fim-op {op} {path}: {}: {}", f.what, f.err);
            ExitCode::from(if f.refused { 3 } else { 1 })
        }
    }
}

/// `ENOSYS` and `EOPNOTSUPP` always mean the kernel or the filesystem lacks
/// the mechanism; `also` names the call's own (`EPERM` from a disabled
/// io_uring, `EXDEV` from `copy_file_range` across filesystems).
fn refusal(e: &io::Error, also: &[i32]) -> bool {
    e.raw_os_error()
        .is_some_and(|n| n == libc::ENOSYS || n == libc::EOPNOTSUPP || also.contains(&n))
}

/// A negative return from a system call, as [`Fail`].
fn sys(what: &str, r: i64, also: &[i32]) -> Result<i64, Fail> {
    if r >= 0 {
        return Ok(r);
    }
    let err = io::Error::last_os_error();
    Err(Fail {
        what: what.to_owned(),
        refused: refusal(&err, also),
        err,
    })
}

fn fail(what: &str, err: io::Error) -> Fail {
    Fail {
        what: what.to_owned(),
        err,
        refused: false,
    }
}

fn cstr(s: &str) -> Result<CString, Fail> {
    CString::new(s).map_err(|_| fail("path", io::Error::from_raw_os_error(libc::EINVAL)))
}

/// An fd closed when dropped.
struct Fd(i32);

impl Drop for Fd {
    fn drop(&mut self) {
        // SAFETY: an fd this process opened and nothing else closes.
        unsafe { libc::close(self.0) };
    }
}

fn open(path: &CString, flags: i32) -> Result<Fd, Fail> {
    // SAFETY: a NUL-terminated path that outlives the call.
    let fd = unsafe { libc::open(path.as_ptr(), flags | libc::O_CLOEXEC, 0o644) };
    Ok(Fd(sys("open", fd.into(), &[])? as i32))
}

fn write_all(fd: &Fd, mut buf: &[u8]) -> Result<(), Fail> {
    while !buf.is_empty() {
        // SAFETY: `buf` is valid for its length.
        let n = unsafe { libc::write(fd.0, buf.as_ptr().cast(), buf.len()) };
        buf = &buf[sys("write", n as i64, &[])? as usize..];
    }
    Ok(())
}

fn size(fd: &Fd) -> Result<i64, Fail> {
    // SAFETY: a zeroed `stat` is a valid out-parameter.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    sys("fstat", unsafe { libc::fstat(fd.0, &mut st) }.into(), &[])?;
    Ok(st.st_size)
}

/// Bytes no earlier op wrote: the op and the clock.
fn fresh_bytes(op: &str) -> Vec<u8> {
    let ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{op} {ns}\n").into_bytes()
}

/// A file outside any watch holding `body`, for the ops that copy from one
/// (removed when dropped).
struct Staged(String, Fd);

impl Staged {
    fn new(body: &[u8]) -> Result<Self, Fail> {
        let path = format!("/var/tmp/trueroot-fim-op.{}", std::process::id());
        let fd = open(&cstr(&path)?, libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC)?;
        write_all(&fd, body)?;
        // SAFETY: an open fd.
        sys(
            "lseek",
            unsafe { libc::lseek(fd.0, 0, libc::SEEK_SET) },
            &[],
        )?;
        Ok(Self(path, fd))
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// The ops whose change is to the content: they print its hash.
const CONTENT: &[&str] = &[
    "write",
    "truncate",
    "ftruncate",
    "otrunc",
    "mmap-write",
    "rename-over",
    "fallocate",
    "splice",
    "sendfile",
    "copy-file-range",
    "io-uring-write",
    "tmpfile-linkat",
    "fd-pass-write",
    "held-fd-write",
];

/// Performs `op` on `path`. A content op checks the content changed and
/// prints `sha256 <hex>` of the file as read back afterwards.
pub fn run(op: &str, path: &str, arg: Option<&str>, out: &mut dyn Write) -> Result<(), Fail> {
    let p = cstr(path)?;
    let before = std::fs::read(path).ok();
    let need =
        |what: &str| arg.ok_or_else(|| fail(what, io::Error::from_raw_os_error(libc::EINVAL)));
    let new = fresh_bytes(op);
    // SAFETY (each block): NUL-terminated strings and buffers that outlive
    // the call, fds this function owns, and out-parameters it owns.
    match op {
        "mount-legacy" | "mount-new" | "umount" => mount(op, &p)?,
        "write" => write_all(&open(&p, libc::O_WRONLY | libc::O_APPEND)?, &new)?,
        "truncate" => {
            let len = before.as_ref().map_or(0, Vec::len) as i64;
            let to = if len > 0 { len - 1 } else { 1 };
            sys(
                "truncate",
                unsafe { libc::truncate(p.as_ptr(), to) }.into(),
                &[],
            )?;
        }
        "ftruncate" => {
            let fd = open(&p, libc::O_WRONLY)?;
            let len = size(&fd)?;
            let to = if len > 0 { len - 1 } else { 1 };
            sys(
                "ftruncate",
                unsafe { libc::ftruncate(fd.0, to) }.into(),
                &[],
            )?;
        }
        "otrunc" => write_all(&open(&p, libc::O_WRONLY | libc::O_TRUNC)?, &new)?,
        "mmap-write" => {
            let fd = open(&p, libc::O_RDWR)?;
            let len = size(&fd)? as usize;
            if len == 0 {
                return Err(fail(
                    "mmap of an empty file",
                    io::Error::from_raw_os_error(libc::EINVAL),
                ));
            }
            let m = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    fd.0,
                    0,
                )
            };
            if m == libc::MAP_FAILED {
                return Err(fail("mmap", io::Error::last_os_error()));
            }
            // The page is dirtied after the close and written back by the
            // last reference, the mapping.
            drop(fd);
            unsafe {
                *m.cast::<u8>() ^= 0x20;
                libc::munmap(m, len);
            }
        }
        "rename-over" => {
            let from = cstr(need("rename-over needs the source")?)?;
            sys(
                "rename",
                unsafe { libc::rename(from.as_ptr(), p.as_ptr()) }.into(),
                &[],
            )?;
        }
        "link" => {
            let from = cstr(need("link needs the existing name")?)?;
            sys(
                "link",
                unsafe { libc::link(from.as_ptr(), p.as_ptr()) }.into(),
                &[],
            )?;
        }
        "symlink" => {
            let to = cstr(need("symlink needs the target")?)?;
            sys(
                "symlink",
                unsafe { libc::symlink(to.as_ptr(), p.as_ptr()) }.into(),
                &[],
            )?;
        }
        "unlink" => sys("unlink", unsafe { libc::unlink(p.as_ptr()) }.into(), &[]).map(drop)?,
        "chmod" => {
            let mode = u32::from_str_radix(arg.unwrap_or("0640"), 8)
                .map_err(|_| fail("chmod mode", io::Error::from_raw_os_error(libc::EINVAL)))?;
            sys(
                "chmod",
                unsafe { libc::chmod(p.as_ptr(), mode) }.into(),
                &[],
            )?;
        }
        "chown" => {
            let (u, g) = arg
                .unwrap_or("1234:5678")
                .split_once(':')
                .and_then(|(u, g)| Some((u.parse().ok()?, g.parse().ok()?)))
                .ok_or_else(|| fail("chown uid:gid", io::Error::from_raw_os_error(libc::EINVAL)))?;
            sys(
                "chown",
                unsafe { libc::chown(p.as_ptr(), u, g) }.into(),
                &[],
            )?;
        }
        "setxattr" => {
            let v = b"fim";
            let r = unsafe {
                libc::setxattr(p.as_ptr(), XATTR.as_ptr(), v.as_ptr().cast(), v.len(), 0)
            };
            sys("setxattr", r.into(), &[])?;
        }
        "removexattr" => {
            sys(
                "removexattr",
                unsafe { libc::removexattr(p.as_ptr(), XATTR.as_ptr()) }.into(),
                &[],
            )?;
        }
        "fallocate" => {
            let fd = open(&p, libc::O_WRONLY)?;
            let len = size(&fd)?;
            sys(
                "fallocate",
                unsafe { libc::fallocate(fd.0, 0, len, 4096) }.into(),
                &[],
            )?;
        }
        "splice" => {
            let mut pipe = [0i32; 2];
            sys(
                "pipe2",
                unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) }.into(),
                &[],
            )?;
            let (r, w) = (Fd(pipe[0]), Fd(pipe[1]));
            write_all(&w, &new)?;
            let fd = open(&p, libc::O_WRONLY)?;
            let mut off: libc::loff_t = size(&fd)?;
            let n =
                unsafe { libc::splice(r.0, std::ptr::null_mut(), fd.0, &mut off, new.len(), 0) };
            short("splice", sys("splice", n as i64, &[])?, new.len())?;
        }
        "sendfile" => {
            let src = Staged::new(&new)?;
            let fd = open(&p, libc::O_WRONLY)?;
            sys(
                "lseek",
                unsafe { libc::lseek(fd.0, 0, libc::SEEK_END) },
                &[],
            )?;
            let n = unsafe { libc::sendfile(fd.0, src.1.0, std::ptr::null_mut(), new.len()) };
            short("sendfile", sys("sendfile", n as i64, &[])?, new.len())?;
        }
        "copy-file-range" => {
            let src = Staged::new(&new)?;
            let fd = open(&p, libc::O_WRONLY)?;
            let mut off: libc::loff_t = size(&fd)?;
            let n = unsafe {
                libc::syscall(
                    libc::SYS_copy_file_range,
                    src.1.0,
                    std::ptr::null_mut::<libc::loff_t>(),
                    fd.0,
                    &mut off,
                    new.len(),
                    0u32,
                )
            };
            short(
                "copy_file_range",
                sys("copy_file_range", n, &[libc::EXDEV])?,
                new.len(),
            )?;
        }
        "io-uring-write" => {
            let fd = open(&p, libc::O_WRONLY)?;
            let at = size(&fd)? as u64;
            let n = uring_write(&fd, &new, at)?;
            short("io_uring write", n, new.len())?;
        }
        "tmpfile-linkat" => {
            let dir = std::path::Path::new(path)
                .parent()
                .and_then(|d| d.to_str())
                .ok_or_else(|| fail("parent", io::Error::from_raw_os_error(libc::EINVAL)))?;
            let fd = unsafe {
                libc::open(
                    cstr(dir)?.as_ptr(),
                    libc::O_TMPFILE | libc::O_WRONLY | libc::O_CLOEXEC,
                    0o644,
                )
            };
            let fd = Fd(sys("open O_TMPFILE", fd.into(), &[libc::EISDIR])? as i32);
            write_all(&fd, &new)?;
            let r = unsafe {
                libc::linkat(
                    fd.0,
                    c"".as_ptr(),
                    libc::AT_FDCWD,
                    p.as_ptr(),
                    libc::AT_EMPTY_PATH,
                )
            };
            sys("linkat", r.into(), &[])?;
        }
        "fd-pass-write" => fd_pass_write(&p, &new, out)?,
        "held-fd-write" => {
            let fifo = cstr(need("held-fd-write needs the fifo")?)?;
            let fd = open(&p, libc::O_WRONLY | libc::O_APPEND)?;
            writeln!(out, "ready")
                .and_then(|()| out.flush())
                .map_err(|e| fail("stdout", e))?;
            let go = open(&fifo, libc::O_RDONLY)?;
            let mut b = [0u8; 1];
            sys(
                "read fifo",
                unsafe { libc::read(go.0, b.as_mut_ptr().cast(), 1) } as i64,
                &[],
            )?;
            write_all(&fd, &new)?;
        }
        _ => {
            return Err(fail(
                &format!("unknown op {op}"),
                io::Error::from_raw_os_error(libc::EINVAL),
            ));
        }
    }
    if CONTENT.contains(&op) {
        let after = std::fs::read(path).map_err(|e| fail("reading back", e))?;
        if before.as_ref() == Some(&after) {
            return Err(fail(
                "content unchanged",
                io::Error::from_raw_os_error(libc::EINVAL),
            ));
        }
        let hex: String = Sha256::digest(&after)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        writeln!(out, "sha256 {hex}").map_err(|e| fail("stdout", e))?;
    }
    Ok(())
}

const XATTR: &std::ffi::CStr = c"security.trueroot-fim";

fn short(what: &str, n: i64, want: usize) -> Result<(), Fail> {
    if n as usize == want {
        Ok(())
    } else {
        Err(fail(
            &format!("{what}: {n} of {want} bytes"),
            io::Error::from_raw_os_error(libc::EIO),
        ))
    }
}

/// Opens `path` here, passes the fd over a socket to a child forked before
/// the open, closes it here; the child writes and closes the last
/// reference. Prints `opener <pid> closer <pid>`.
fn fd_pass_write(path: &CString, body: &[u8], out: &mut dyn Write) -> Result<(), Fail> {
    let mut sv = [0i32; 2];
    // SAFETY: an out-array of two fds.
    let r = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    };
    sys("socketpair", r.into(), &[])?;
    let (mine, theirs) = (Fd(sv[0]), Fd(sv[1]));
    // SAFETY: the child calls only async-signal-safe functions on memory
    // set up before the fork, then `_exit`s.
    let child = sys("fork", unsafe { libc::fork() }.into(), &[])? as i32;
    if child == 0 {
        unsafe { libc::_exit(pass_child(theirs.0, body)) };
    }
    drop(theirs);
    let fd = open(path, libc::O_WRONLY | libc::O_APPEND)?;
    let sent = send_fd(mine.0, fd.0);
    drop(fd);
    let mut status = 0;
    // SAFETY: our child, an out-parameter we own.
    unsafe { libc::waitpid(child, &mut status, 0) };
    sent?;
    if !(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0) {
        return Err(fail(
            &format!("closer exited {status:#x}"),
            io::Error::from_raw_os_error(libc::EIO),
        ));
    }
    writeln!(out, "opener {} closer {child}", std::process::id()).map_err(|e| fail("stdout", e))
}

#[repr(C)]
union Cmsg {
    hdr: libc::cmsghdr,
    buf: [u8; 64],
}

fn send_fd(sock: i32, fd: i32) -> Result<(), Fail> {
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    // SAFETY: a zeroed control buffer large enough for one fd, filled
    // through the CMSG accessors.
    unsafe {
        let mut c: Cmsg = std::mem::zeroed();
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = (&raw mut c).cast();
        msg.msg_controllen = libc::CMSG_SPACE(4) as _;
        let h = libc::CMSG_FIRSTHDR(&msg);
        (*h).cmsg_level = libc::SOL_SOCKET;
        (*h).cmsg_type = libc::SCM_RIGHTS;
        (*h).cmsg_len = libc::CMSG_LEN(4) as _;
        libc::CMSG_DATA(h).cast::<i32>().write_unaligned(fd);
        sys("sendmsg", libc::sendmsg(sock, &msg, 0) as i64, &[])?;
    }
    Ok(())
}

/// The child of [`fd_pass_write`]: its exit code.
fn pass_child(sock: i32, body: &[u8]) -> i32 {
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    // SAFETY: as in `send_fd`; only async-signal-safe calls.
    unsafe {
        let mut c: Cmsg = std::mem::zeroed();
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = (&raw mut c).cast();
        msg.msg_controllen = libc::CMSG_SPACE(4) as _;
        if libc::recvmsg(sock, &mut msg, 0) != 1 {
            return 10;
        }
        let h = libc::CMSG_FIRSTHDR(&msg);
        if h.is_null() || (*h).cmsg_type != libc::SCM_RIGHTS {
            return 11;
        }
        let fd = libc::CMSG_DATA(h).cast::<i32>().read_unaligned();
        let mut rest = body;
        while !rest.is_empty() {
            let n = libc::write(fd, rest.as_ptr().cast(), rest.len());
            if n <= 0 {
                return 12;
            }
            rest = &rest[n as usize..];
        }
        if libc::close(fd) != 0 {
            return 13;
        }
    }
    0
}

#[repr(C)]
#[derive(Default)]
struct SqOff {
    head: u32,
    tail: u32,
    ring_mask: u32,
    ring_entries: u32,
    flags: u32,
    dropped: u32,
    array: u32,
    resv1: u32,
    user_addr: u64,
}

#[repr(C)]
#[derive(Default)]
struct CqOff {
    head: u32,
    tail: u32,
    ring_mask: u32,
    ring_entries: u32,
    overflow: u32,
    cqes: u32,
    flags: u32,
    resv1: u32,
    user_addr: u64,
}

/// `struct io_uring_params`.
#[repr(C)]
#[derive(Default)]
struct UringParams {
    sq_entries: u32,
    cq_entries: u32,
    flags: u32,
    sq_thread_cpu: u32,
    sq_thread_idle: u32,
    features: u32,
    wq_fd: u32,
    resv: [u32; 3],
    sq_off: SqOff,
    cq_off: CqOff,
}

/// `struct io_uring_sqe`, the fields a write uses.
#[repr(C)]
struct Sqe {
    opcode: u8,
    flags: u8,
    ioprio: u16,
    fd: i32,
    off: u64,
    addr: u64,
    len: u32,
    rw_flags: u32,
    user_data: u64,
    pad: [u64; 3],
}

/// `struct io_uring_cqe`.
#[repr(C)]
struct Cqe {
    user_data: u64,
    res: i32,
    flags: u32,
}

/// One `IORING_OP_WRITE` of `buf` at `at` through a ring of one entry: the
/// bytes written. `EPERM` from setup (io_uring disabled) is a refusal.
fn uring_write(fd: &Fd, buf: &[u8], at: u64) -> Result<i64, Fail> {
    const IORING_OP_WRITE: u8 = 23;
    const IORING_OFF_SQ_RING: i64 = 0;
    const IORING_OFF_CQ_RING: i64 = 0x800_0000;
    const IORING_OFF_SQES: i64 = 0x1000_0000;
    const IORING_ENTER_GETEVENTS: u32 = 1;
    let mut p = UringParams::default();
    // SAFETY: an out-parameter of the size the kernel expects.
    let ring = unsafe { libc::syscall(libc::SYS_io_uring_setup, 1u32, &raw mut p) };
    let ring = Fd(sys("io_uring_setup", ring, &[libc::EPERM])? as i32);
    let map = |len: usize, off: i64| -> Result<*mut u8, Fail> {
        // SAFETY: a fresh shared mapping of the ring fd.
        let m = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_POPULATE,
                ring.0,
                off,
            )
        };
        if m == libc::MAP_FAILED {
            Err(fail("mmap io_uring", io::Error::last_os_error()))
        } else {
            Ok(m.cast())
        }
    };
    let sq_len = (p.sq_off.array + p.sq_entries * 4) as usize;
    let cq_len = (p.cq_off.cqes + p.cq_entries * std::mem::size_of::<Cqe>() as u32) as usize;
    let sqes_len = p.sq_entries as usize * std::mem::size_of::<Sqe>();
    let sq = map(sq_len, IORING_OFF_SQ_RING)?;
    let cq = map(cq_len, IORING_OFF_CQ_RING)?;
    let sqes = map(sqes_len, IORING_OFF_SQES)?;
    // SAFETY: offsets the kernel gave for these mappings; the ring's head
    // and tail are shared with the kernel, so they are accessed atomically.
    let res = unsafe {
        use std::sync::atomic::{AtomicU32, Ordering};
        sqes.cast::<Sqe>().write(Sqe {
            opcode: IORING_OP_WRITE,
            flags: 0,
            ioprio: 0,
            fd: fd.0,
            off: at,
            addr: buf.as_ptr() as u64,
            len: buf.len() as u32,
            rw_flags: 0,
            user_data: 1,
            pad: [0; 3],
        });
        let mask = *sq.add(p.sq_off.ring_mask as usize).cast::<u32>();
        let tail = &*sq.add(p.sq_off.tail as usize).cast::<AtomicU32>();
        let t = tail.load(Ordering::Acquire);
        *sq.add(p.sq_off.array as usize)
            .cast::<u32>()
            .add((t & mask) as usize) = 0;
        tail.store(t.wrapping_add(1), Ordering::Release);
        let entered = libc::syscall(
            libc::SYS_io_uring_enter,
            ring.0,
            1u32,
            1u32,
            IORING_ENTER_GETEVENTS,
            std::ptr::null::<libc::c_void>(),
            0usize,
        );
        let r = sys("io_uring_enter", entered, &[]);
        let cmask = *cq.add(p.cq_off.ring_mask as usize).cast::<u32>();
        let head = &*cq.add(p.cq_off.head as usize).cast::<AtomicU32>();
        let ctail = &*cq.add(p.cq_off.tail as usize).cast::<AtomicU32>();
        let h = head.load(Ordering::Acquire);
        let got = if r.is_ok() && ctail.load(Ordering::Acquire) != h {
            let c = &*cq
                .add(p.cq_off.cqes as usize)
                .cast::<Cqe>()
                .add((h & cmask) as usize);
            head.store(h.wrapping_add(1), Ordering::Release);
            Some(c.res)
        } else {
            None
        };
        libc::munmap(sqes.cast(), sqes_len);
        libc::munmap(cq.cast(), cq_len);
        libc::munmap(sq.cast(), sq_len);
        r?;
        got
    };
    match res {
        Some(n) if n >= 0 => Ok(n.into()),
        Some(n) => {
            let err = io::Error::from_raw_os_error(-n);
            Err(Fail {
                what: "io_uring write".into(),
                refused: refusal(&err, &[libc::EINVAL]),
                err,
            })
        }
        None => Err(fail(
            "io_uring: no completion",
            io::Error::from_raw_os_error(libc::EIO),
        )),
    }
}

/// A tmpfs mounted on `dir` with `mount(2)`, or with `fsopen`/`fsconfig`/
/// `fsmount`/`move_mount` (which reaches `security_move_mount`, not
/// `security_sb_mount`), or `dir` unmounted.
fn mount(op: &str, d: &CString) -> Result<(), Fail> {
    // SAFETY (each call): NUL-terminated strings that outlive the call,
    // null where the kernel takes none, and fds this function owns.
    match op {
        "mount-legacy" => {
            let r = unsafe {
                libc::mount(
                    c"none".as_ptr(),
                    d.as_ptr(),
                    c"tmpfs".as_ptr(),
                    0,
                    std::ptr::null(),
                )
            };
            sys("mount", r.into(), &[])?;
        }
        "umount" => {
            sys(
                "umount",
                unsafe { libc::umount2(d.as_ptr(), 0) }.into(),
                &[],
            )?;
        }
        _ => {
            let fs = Fd(sys(
                "fsopen",
                unsafe { libc::syscall(libc::SYS_fsopen, c"tmpfs".as_ptr(), 0) },
                &[],
            )? as i32);
            const FSCONFIG_CMD_CREATE: libc::c_long = 6;
            sys(
                "fsconfig",
                unsafe {
                    libc::syscall(
                        libc::SYS_fsconfig,
                        fs.0,
                        FSCONFIG_CMD_CREATE,
                        std::ptr::null::<libc::c_char>(),
                        std::ptr::null::<libc::c_void>(),
                        0,
                    )
                },
                &[],
            )?;
            let mnt = Fd(sys(
                "fsmount",
                unsafe { libc::syscall(libc::SYS_fsmount, fs.0, 0, 0) },
                &[],
            )? as i32);
            const MOVE_MOUNT_F_EMPTY_PATH: libc::c_long = 4;
            sys(
                "move_mount",
                unsafe {
                    libc::syscall(
                        libc::SYS_move_mount,
                        mnt.0,
                        c"".as_ptr(),
                        libc::AT_FDCWD,
                        d.as_ptr(),
                        MOVE_MOUNT_F_EMPTY_PATH,
                    )
                },
                &[],
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::PathBuf;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("fim-op-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn hex(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// Runs `op`; `None` when the kernel refused the mechanism.
    fn go(op: &str, path: &str, arg: Option<&str>) -> Option<String> {
        let mut out = Vec::new();
        match run(op, path, arg, &mut out) {
            Ok(()) => Some(String::from_utf8(out).unwrap()),
            Err(f) if f.refused => None,
            Err(f) => panic!("{op}: {f:?}"),
        }
    }

    fn printed_hash(out: &str) -> &str {
        out.lines()
            .find_map(|l| l.strip_prefix("sha256 "))
            .unwrap_or_else(|| panic!("no sha256 line in {out:?}"))
    }

    #[test]
    fn content_ops_change_the_file_and_print_its_new_hash() {
        let d = dir("content");
        for op in [
            "write",
            "truncate",
            "ftruncate",
            "otrunc",
            "mmap-write",
            "fallocate",
            "splice",
            "sendfile",
            "copy-file-range",
            "io-uring-write",
            "fd-pass-write",
        ] {
            let f = d.join(op);
            fs::write(&f, format!("initial {op}\n")).unwrap();
            let before = fs::read(&f).unwrap();
            let Some(out) = go(op, f.to_str().unwrap(), None) else {
                println!("{op}: refused by this kernel");
                continue;
            };
            let after = fs::read(&f).unwrap();
            assert_ne!(before, after, "{op} left the content as it was");
            assert_eq!(printed_hash(&out), hex(&after), "{op}");
        }
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn name_ops_make_the_name() {
        let d = dir("names");
        let src = d.join("outside");
        fs::write(&src, "staged\n").unwrap();
        let over = d.join("over");
        fs::write(&over, "old\n").unwrap();
        let out = go("rename-over", over.to_str().unwrap(), src.to_str()).unwrap();
        assert_eq!(fs::read(&over).unwrap(), b"staged\n");
        assert_eq!(printed_hash(&out), hex(b"staged\n"));
        assert!(!src.exists());

        let linked = d.join("linked");
        go("link", linked.to_str().unwrap(), over.to_str()).unwrap();
        assert_eq!(
            fs::metadata(&linked).unwrap().ino(),
            fs::metadata(&over).unwrap().ino()
        );

        let sym = d.join("sym");
        go("symlink", sym.to_str().unwrap(), Some("over")).unwrap();
        assert_eq!(fs::read_link(&sym).unwrap(), PathBuf::from("over"));

        if let Some(out) = go("tmpfile-linkat", d.join("tmp").to_str().unwrap(), None) {
            let body = fs::read(d.join("tmp")).unwrap();
            assert_eq!(printed_hash(&out), hex(&body));
        }

        go("unlink", linked.to_str().unwrap(), None).unwrap();
        assert!(!linked.exists());
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn attribute_ops_set_what_they_name() {
        let d = dir("attrs");
        let f = d.join("f");
        fs::write(&f, "x\n").unwrap();
        go("chmod", f.to_str().unwrap(), None).unwrap();
        assert_eq!(
            fs::metadata(&f).unwrap().permissions().mode() & 0o7777,
            0o640
        );
        go("chmod", f.to_str().unwrap(), Some("0604")).unwrap();
        assert_eq!(
            fs::metadata(&f).unwrap().permissions().mode() & 0o7777,
            0o604
        );
        // Only root may give a file away; elsewhere the call is refused
        // with EPERM, which is exit 1, not 3.
        let mut out = Vec::new();
        let r = run("chown", f.to_str().unwrap(), Some("1234:5678"), &mut out);
        if unsafe { libc::geteuid() } == 0 {
            r.unwrap();
            let m = fs::metadata(&f).unwrap();
            assert_eq!((m.uid(), m.gid()), (1234, 5678));
        } else {
            assert!(!r.unwrap_err().refused);
        }
        // A security.* name needs CAP_SYS_ADMIN: elsewhere EPERM, exit 1.
        let r = run("setxattr", f.to_str().unwrap(), None, &mut out);
        if unsafe { libc::geteuid() } == 0 {
            r.unwrap();
            go("removexattr", f.to_str().unwrap(), None).unwrap();
        } else {
            let e = r.unwrap_err();
            assert!(
                !e.refused && e.err.raw_os_error() == Some(libc::EPERM),
                "{e:?}"
            );
        }
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn fd_pass_write_is_closed_by_another_process() {
        let d = dir("pass");
        let f = d.join("f");
        fs::write(&f, "x\n").unwrap();
        let out = go("fd-pass-write", f.to_str().unwrap(), None).unwrap();
        let line = out.lines().find(|l| l.starts_with("opener ")).unwrap();
        let w: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(w[0..1], ["opener"]);
        assert_eq!(w[1], std::process::id().to_string());
        assert_eq!(w[2], "closer");
        assert_ne!(w[3], w[1]);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn held_fd_write_waits_for_the_fifo() {
        let d = dir("held");
        let f = d.join("f");
        fs::write(&f, "x\n").unwrap();
        let fifo = d.join("go");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let fifo2 = fifo.clone();
        let f2 = f.clone();
        let t = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            assert_eq!(fs::read(&f2).unwrap(), b"x\n", "wrote before the byte");
            fs::write(&fifo2, b"g").unwrap();
        });
        let out = go("held-fd-write", f.to_str().unwrap(), fifo.to_str()).unwrap();
        t.join().unwrap();
        assert!(out.starts_with("ready\n"), "{out:?}");
        assert_eq!(printed_hash(&out), hex(&fs::read(&f).unwrap()));
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn an_unknown_op_or_a_missing_file_is_exit_1() {
        let mut out = Vec::new();
        assert!(
            !run("nope", "/nonexistent", None, &mut out)
                .unwrap_err()
                .refused
        );
        assert!(
            !run("write", "/nonexistent/x", None, &mut out)
                .unwrap_err()
                .refused
        );
    }

    #[test]
    fn refused_errnos_are_the_mechanism_ones() {
        let e = |n| io::Error::from_raw_os_error(n);
        assert!(refusal(&e(libc::ENOSYS), &[]));
        assert!(refusal(&e(libc::EOPNOTSUPP), &[]));
        assert!(!refusal(&e(libc::EPERM), &[]));
        assert!(refusal(&e(libc::EPERM), &[libc::EPERM]));
        assert!(!refusal(&e(libc::ENOENT), &[libc::EPERM]));
    }
}
