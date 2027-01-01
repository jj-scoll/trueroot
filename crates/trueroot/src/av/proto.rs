//! Wire protocol between the daemon and a `scan-worker`: fixed little-endian
//! frames, one per `SOCK_SEQPACKET` datagram, file descriptors as
//! `SCM_RIGHTS`. No `serde`: a worker reply is bounded integers and
//! length-capped strings, and everything else is rejected.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

use super::engine::RuleMeta;

/// Largest frame either side sends or accepts.
pub const MAX_FRAME: usize = 64 * 1024;
/// Most file descriptors one frame carries.
pub const MAX_FDS: usize = 64;
/// Most rule indices one result names.
pub const MAX_INDICES: usize = 64;
/// Longest string field (a rule identifier, namespace, author, licence or
/// rule-file name), in bytes. Longer ones are cut when encoded.
pub const MAX_STRING: usize = 128;
/// Longest `Fatal` reason, in bytes.
pub const MAX_REASON: usize = 256;
/// Most rules one `Ready` frame carries; a longer table is sent in several.
pub const READY_CHUNK: usize = 100;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProtoError {
    Truncated,
    TooLong,
    Trailing,
    UnknownTag(u8),
    TooMany,
    BadRuleIndex(u32),
    BadResult,
    BadString,
    BadFlag(u8),
}

impl std::fmt::Display for ProtoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated => f.write_str("frame cut short"),
            Self::TooLong => f.write_str("frame or field too long"),
            Self::Trailing => f.write_str("bytes after the frame"),
            Self::UnknownTag(t) => write!(f, "unknown message tag {t}"),
            Self::TooMany => f.write_str("too many items"),
            Self::BadRuleIndex(i) => write!(f, "rule index {i} out of range"),
            Self::BadResult => f.write_str("inconsistent result"),
            Self::BadString => f.write_str("string is not UTF-8"),
            Self::BadFlag(b) => write!(f, "flag byte {b} is neither 0 nor 1"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToWorker {
    /// Rule files, one fd per name, at most [`MAX_FDS`] per frame; repeated
    /// until [`ToWorker::RulesDone`]. A name is the file's YARA namespace.
    Rules {
        names: Vec<String>,
    },
    RulesDone,
    /// Scan the one fd that comes with the frame.
    Scan {
        id: u64,
        size: u64,
        deadline_ms: u32,
    },
    /// Abort. Only a daemon started with a test flag sends it.
    Crash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum WireResult {
    Clean = 0,
    Match = 1,
    Timeout = 2,
    IoError = 3,
    TooLarge = 4,
}

impl WireResult {
    pub fn from_wire(b: u8) -> Option<Self> {
        Some(match b {
            0 => Self::Clean,
            1 => Self::Match,
            2 => Self::Timeout,
            3 => Self::IoError,
            4 => Self::TooLarge,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FromWorker {
    /// The compiled rule table, [`READY_CHUNK`] rules per frame; `total` is
    /// the size of the whole table.
    Ready {
        /// -1 when landlock is not available.
        landlock_abi: i32,
        seccomp: bool,
        uid: u32,
        total: u32,
        rules: Vec<RuleMeta>,
    },
    Result {
        id: u64,
        result: WireResult,
        rule_indices: Vec<u32>,
        bytes_scanned: u64,
        duration_ms: u32,
    },
    Fatal {
        reason: String,
    },
}

const TO_RULES: u8 = 1;
const TO_RULES_DONE: u8 = 2;
const TO_SCAN: u8 = 3;
const TO_CRASH: u8 = 4;
const FROM_READY: u8 = 1;
const FROM_RESULT: u8 = 2;
const FROM_FATAL: u8 = 3;

/// `s` cut to at most `max` bytes on a character boundary.
fn cut(s: &str, max: usize) -> &str {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn put_str(out: &mut Vec<u8>, s: &str, max: usize) {
    let s = cut(s, max);
    out.extend_from_slice(&(s.len() as u16).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn put_opt(out: &mut Vec<u8>, s: Option<&str>) {
    match s {
        Some(s) => {
            out.push(1);
            put_str(out, s, MAX_STRING);
        }
        None => out.push(0),
    }
}

pub(super) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(super) fn new(buf: &'a [u8]) -> Result<Self, ProtoError> {
        if buf.len() > MAX_FRAME {
            return Err(ProtoError::TooLong);
        }
        Ok(Self(buf))
    }
    pub(super) fn take(&mut self, n: usize) -> Result<&'a [u8], ProtoError> {
        if self.0.len() < n {
            return Err(ProtoError::Truncated);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }
    pub(super) fn array<const N: usize>(&mut self) -> Result<[u8; N], ProtoError> {
        let mut a = [0; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }
    pub(super) fn u8(&mut self) -> Result<u8, ProtoError> {
        Ok(self.array::<1>()?[0])
    }
    pub(super) fn flag(&mut self) -> Result<bool, ProtoError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            b => Err(ProtoError::BadFlag(b)),
        }
    }
    pub(super) fn u16(&mut self) -> Result<u16, ProtoError> {
        Ok(u16::from_le_bytes(self.array()?))
    }
    pub(super) fn u32(&mut self) -> Result<u32, ProtoError> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    pub(super) fn u64(&mut self) -> Result<u64, ProtoError> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    fn string(&mut self, max: usize) -> Result<String, ProtoError> {
        let n = usize::from(self.u16()?);
        if n > max {
            return Err(ProtoError::TooLong);
        }
        String::from_utf8(self.take(n)?.to_vec()).map_err(|_| ProtoError::BadString)
    }
    fn opt(&mut self) -> Result<Option<String>, ProtoError> {
        self.flag()?.then(|| self.string(MAX_STRING)).transpose()
    }
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub(super) fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.0)
    }
    fn end(self) -> Result<(), ProtoError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(ProtoError::Trailing)
        }
    }
}

impl ToWorker {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::Rules { names } => {
                out.push(TO_RULES);
                out.extend_from_slice(&(names.len() as u32).to_le_bytes());
                for n in names {
                    put_str(&mut out, n, MAX_STRING);
                }
            }
            Self::RulesDone => out.push(TO_RULES_DONE),
            Self::Scan {
                id,
                size,
                deadline_ms,
            } => {
                out.push(TO_SCAN);
                out.extend_from_slice(&id.to_le_bytes());
                out.extend_from_slice(&size.to_le_bytes());
                out.extend_from_slice(&deadline_ms.to_le_bytes());
            }
            Self::Crash => out.push(TO_CRASH),
        }
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut r = Reader::new(buf)?;
        let msg = match r.u8()? {
            TO_RULES => {
                let n = r.u32()? as usize;
                if n > MAX_FDS {
                    return Err(ProtoError::TooMany);
                }
                let mut names = Vec::with_capacity(n);
                for _ in 0..n {
                    names.push(r.string(MAX_STRING)?);
                }
                Self::Rules { names }
            }
            TO_RULES_DONE => Self::RulesDone,
            TO_SCAN => Self::Scan {
                id: r.u64()?,
                size: r.u64()?,
                deadline_ms: r.u32()?,
            },
            TO_CRASH => Self::Crash,
            t => return Err(ProtoError::UnknownTag(t)),
        };
        r.end()?;
        Ok(msg)
    }
}

impl FromWorker {
    /// `Ready` must carry at most [`READY_CHUNK`] rules and `Result` at most
    /// [`MAX_INDICES`] indices; the decoder refuses more.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::Ready {
                landlock_abi,
                seccomp,
                uid,
                total,
                rules,
            } => {
                out.push(FROM_READY);
                out.extend_from_slice(&landlock_abi.to_le_bytes());
                out.push(u8::from(*seccomp));
                out.extend_from_slice(&uid.to_le_bytes());
                out.extend_from_slice(&total.to_le_bytes());
                out.extend_from_slice(&(rules.len() as u16).to_le_bytes());
                for m in rules {
                    put_str(&mut out, &m.identifier, MAX_STRING);
                    put_str(&mut out, &m.namespace, MAX_STRING);
                    put_opt(&mut out, m.author.as_deref());
                    put_opt(&mut out, m.license.as_deref());
                }
            }
            Self::Result {
                id,
                result,
                rule_indices,
                bytes_scanned,
                duration_ms,
            } => {
                out.push(FROM_RESULT);
                out.extend_from_slice(&id.to_le_bytes());
                out.push(*result as u8);
                out.extend_from_slice(&(rule_indices.len() as u32).to_le_bytes());
                for i in rule_indices {
                    out.extend_from_slice(&i.to_le_bytes());
                }
                out.extend_from_slice(&bytes_scanned.to_le_bytes());
                out.extend_from_slice(&duration_ms.to_le_bytes());
            }
            Self::Fatal { reason } => {
                out.push(FROM_FATAL);
                put_str(&mut out, reason, MAX_REASON);
            }
        }
        out
    }
}

/// Decodes a worker's frame. `rule_count` is the size of the rule table the
/// worker announced; a result naming an index at or past it is refused, as
/// is a match that names no rule or any other result that names one.
pub fn decode_from_worker(buf: &[u8], rule_count: u32) -> Result<FromWorker, ProtoError> {
    let mut r = Reader::new(buf)?;
    let msg = match r.u8()? {
        FROM_READY => {
            let landlock_abi = i32::from_le_bytes(r.array()?);
            let seccomp = r.flag()?;
            let uid = r.u32()?;
            let total = r.u32()?;
            let n = usize::from(r.u16()?);
            if n > READY_CHUNK {
                return Err(ProtoError::TooMany);
            }
            let mut rules = Vec::with_capacity(n);
            for _ in 0..n {
                rules.push(RuleMeta {
                    identifier: r.string(MAX_STRING)?,
                    namespace: r.string(MAX_STRING)?,
                    author: r.opt()?,
                    license: r.opt()?,
                });
            }
            FromWorker::Ready {
                landlock_abi,
                seccomp,
                uid,
                total,
                rules,
            }
        }
        FROM_RESULT => {
            let id = r.u64()?;
            let code = r.u8()?;
            let n = r.u32()? as usize;
            if n > MAX_INDICES {
                return Err(ProtoError::TooMany);
            }
            let mut rule_indices = Vec::with_capacity(n);
            for _ in 0..n {
                rule_indices.push(r.u32()?);
            }
            let bytes_scanned = r.u64()?;
            let duration_ms = r.u32()?;
            let result = WireResult::from_wire(code).ok_or(ProtoError::BadResult)?;
            if (result == WireResult::Match) == rule_indices.is_empty() {
                return Err(ProtoError::BadResult);
            }
            if let Some(i) = rule_indices.iter().find(|i| **i >= rule_count) {
                return Err(ProtoError::BadRuleIndex(*i));
            }
            FromWorker::Result {
                id,
                result,
                rule_indices,
                bytes_scanned,
                duration_ms,
            }
        }
        FROM_FATAL => FromWorker::Fatal {
            reason: r.string(MAX_REASON)?,
        },
        t => return Err(ProtoError::UnknownTag(t)),
    };
    r.end()?;
    Ok(msg)
}

/// Room for [`MAX_FDS`] descriptors in one control message, 8-aligned.
#[repr(C, align(8))]
struct Control([u8; CONTROL_LEN]);
const CONTROL_LEN: usize = 16 + MAX_FDS * size_of::<RawFd>();

/// Sends `msg` as one datagram with `fds` attached.
pub fn send(sock: BorrowedFd, msg: &[u8], fds: &[BorrowedFd]) -> io::Result<()> {
    if msg.len() > MAX_FRAME || fds.len() > MAX_FDS {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let mut iov = libc::iovec {
        iov_base: msg.as_ptr() as *mut libc::c_void,
        iov_len: msg.len(),
    };
    let mut control = Control([0; CONTROL_LEN]);
    // SAFETY: an all-zero msghdr is valid.
    let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
    hdr.msg_iov = &mut iov;
    hdr.msg_iovlen = 1;
    if !fds.is_empty() {
        let bytes = size_of_val(fds) as u32;
        // SAFETY: CMSG_SPACE/CMSG_LEN are pure arithmetic.
        let space = unsafe { libc::CMSG_SPACE(bytes) } as usize;
        debug_assert!(space <= CONTROL_LEN);
        hdr.msg_control = control.0.as_mut_ptr().cast();
        hdr.msg_controllen = space as _;
        // SAFETY: `control` is 8-aligned and holds `space` bytes, so the
        // first header and its `fds.len()` ints fit; `BorrowedFd` is a
        // transparent `RawFd`.
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&hdr);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(bytes) as _;
            std::ptr::copy_nonoverlapping(
                fds.as_ptr().cast::<u8>(),
                libc::CMSG_DATA(c),
                bytes as usize,
            );
        }
    }
    loop {
        // SAFETY: `hdr` points at `iov` and `control`, both alive here.
        let n = unsafe { libc::sendmsg(sock.as_raw_fd(), &hdr, libc::MSG_NOSIGNAL) };
        if n >= 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// Receives one datagram into `buf` with the descriptors sent with it
/// (close-on-exec). `Ok((0, _))` means the peer closed. A datagram longer
/// than `buf`, or more descriptors than [`MAX_FDS`], is an error.
pub fn recv(sock: BorrowedFd, buf: &mut [u8]) -> io::Result<(usize, Vec<OwnedFd>)> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut control = Control([0; CONTROL_LEN]);
    // SAFETY: an all-zero msghdr is valid.
    let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
    hdr.msg_iov = &mut iov;
    hdr.msg_iovlen = 1;
    hdr.msg_control = control.0.as_mut_ptr().cast();
    hdr.msg_controllen = CONTROL_LEN as _;
    let n = loop {
        // SAFETY: `hdr` points at `iov` and `control`, both alive here.
        let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut hdr, libc::MSG_CMSG_CLOEXEC) };
        if n >= 0 {
            break n as usize;
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    };
    // Take ownership of every descriptor before any early return, so none
    // leaks.
    let mut fds = Vec::new();
    // SAFETY: the kernel filled `msg_controllen` bytes of `control` with
    // well-formed headers; each SCM_RIGHTS payload is whole ints, and each
    // int is a descriptor this process now owns.
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&hdr);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                let bytes = (*c).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                let data = libc::CMSG_DATA(c).cast::<RawFd>();
                for i in 0..bytes / size_of::<RawFd>() {
                    fds.push(OwnedFd::from_raw_fd(data.add(i).read_unaligned()));
                }
            }
            c = libc::CMSG_NXTHDR(&hdr, c);
        }
    }
    if hdr.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "datagram or control message truncated",
        ));
    }
    Ok((n, fds))
}

/// Makes [`recv`] on `sock` give up with `WouldBlock` after `timeout`.
pub fn set_recv_timeout(sock: BorrowedFd, timeout: std::time::Duration) -> io::Result<()> {
    let tv = libc::timeval {
        tv_sec: timeout.as_secs() as libc::time_t,
        tv_usec: timeout.subsec_micros() as libc::suseconds_t,
    };
    // SAFETY: `tv` is a live timeval of the size passed.
    let r = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const tv).cast(),
            size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::fd::{AsFd, FromRawFd, OwnedFd};

    fn meta(i: u32) -> RuleMeta {
        RuleMeta {
            identifier: format!("rule_{i}"),
            namespace: "set".into(),
            author: (i % 2 == 0).then(|| "someone".to_owned()),
            license: Some("MIT".into()),
        }
    }

    fn pair() -> (OwnedFd, OwnedFd) {
        let mut fds = [0; 2];
        // SAFETY: `fds` is a valid array of two ints.
        let r = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        assert_eq!(r, 0);
        // SAFETY: both fds were just created and are owned by nobody else.
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    #[test]
    fn roundtrip_every_message() {
        for m in [
            ToWorker::Rules {
                names: vec!["trueroot".into(), "extra".into()],
            },
            ToWorker::RulesDone,
            ToWorker::Scan {
                id: 7,
                size: 1 << 33,
                deadline_ms: 10_000,
            },
            ToWorker::Crash,
        ] {
            assert_eq!(ToWorker::decode(&m.encode()), Ok(m));
        }
        for m in [
            FromWorker::Ready {
                landlock_abi: -1,
                seccomp: true,
                uid: 65534,
                total: 3,
                rules: vec![meta(0), meta(1)],
            },
            FromWorker::Result {
                id: u64::MAX,
                result: WireResult::Match,
                rule_indices: vec![0, 2],
                bytes_scanned: 4096,
                duration_ms: 12,
            },
            FromWorker::Result {
                id: 1,
                result: WireResult::Clean,
                rule_indices: vec![],
                bytes_scanned: 0,
                duration_ms: 0,
            },
            FromWorker::Fatal {
                reason: "seccomp: EINVAL".into(),
            },
        ] {
            assert_eq!(decode_from_worker(&m.encode(), 3), Ok(m));
        }
        for (r, byte) in [
            (WireResult::Clean, 0),
            (WireResult::Match, 1),
            (WireResult::Timeout, 2),
            (WireResult::IoError, 3),
            (WireResult::TooLarge, 4),
        ] {
            assert_eq!(r as u8, byte);
            assert_eq!(WireResult::from_wire(byte), Some(r));
        }
        assert_eq!(WireResult::from_wire(5), None);
    }

    #[test]
    fn oversized_frame_is_rejected() {
        let big = vec![3u8; MAX_FRAME + 1];
        assert_eq!(decode_from_worker(&big, 1), Err(ProtoError::TooLong));
        assert_eq!(ToWorker::decode(&big), Err(ProtoError::TooLong));
        // A result that claims more than 64 indices.
        let mut m = FromWorker::Result {
            id: 1,
            result: WireResult::Match,
            rule_indices: vec![0; 64],
            bytes_scanned: 1,
            duration_ms: 1,
        }
        .encode();
        assert!(decode_from_worker(&m, 1).is_ok());
        // Trailing bytes after a well-formed frame.
        m.push(0);
        assert_eq!(decode_from_worker(&m, 1), Err(ProtoError::Trailing));
        let mut many = vec![2u8];
        many.extend_from_slice(&1u64.to_le_bytes());
        many.push(WireResult::Match as u8);
        many.extend_from_slice(&65u32.to_le_bytes());
        many.extend_from_slice(&[0; 65 * 4]);
        many.extend_from_slice(&[0; 12]);
        assert_eq!(decode_from_worker(&many, 1), Err(ProtoError::TooMany));
    }

    #[test]
    fn truncated_frame_is_rejected() {
        let full = FromWorker::Result {
            id: 9,
            result: WireResult::Match,
            rule_indices: vec![1],
            bytes_scanned: 10,
            duration_ms: 3,
        }
        .encode();
        for n in 0..full.len() {
            assert_eq!(
                decode_from_worker(&full[..n], 2),
                Err(ProtoError::Truncated),
                "{n} of {} bytes",
                full.len()
            );
        }
        assert_eq!(
            decode_from_worker(&[99], 2),
            Err(ProtoError::UnknownTag(99))
        );
        assert_eq!(ToWorker::decode(&[99]), Err(ProtoError::UnknownTag(99)));
    }

    #[test]
    fn reply_with_unknown_rule_index_is_rejected() {
        let m = FromWorker::Result {
            id: 1,
            result: WireResult::Match,
            rule_indices: vec![0, 5],
            bytes_scanned: 1,
            duration_ms: 1,
        }
        .encode();
        assert_eq!(decode_from_worker(&m, 5), Err(ProtoError::BadRuleIndex(5)));
        assert!(decode_from_worker(&m, 6).is_ok());
        // An unknown result code, a match naming no rule, a clean naming one.
        let mut bad = m.clone();
        bad[9] = 9;
        assert_eq!(decode_from_worker(&bad, 6), Err(ProtoError::BadResult));
        for (result, rule_indices) in [(WireResult::Match, vec![]), (WireResult::Clean, vec![0])] {
            let m = FromWorker::Result {
                id: 1,
                result,
                rule_indices,
                bytes_scanned: 1,
                duration_ms: 1,
            }
            .encode();
            assert_eq!(decode_from_worker(&m, 6), Err(ProtoError::BadResult));
        }
    }

    #[test]
    fn flag_byte_other_than_0_or_1_is_rejected() {
        let good = FromWorker::Ready {
            landlock_abi: 4,
            seccomp: true,
            uid: 65534,
            total: 1,
            rules: vec![RuleMeta {
                identifier: "r".into(),
                namespace: "n".into(),
                author: None,
                license: None,
            }],
        }
        .encode();
        assert!(decode_from_worker(&good, 0).is_ok());
        // The seccomp byte, and the two that say whether a string follows.
        for at in [5, good.len() - 2, good.len() - 1] {
            for flag in [2, 0xff] {
                let mut bad = good.clone();
                bad[at] = flag;
                assert_eq!(
                    decode_from_worker(&bad, 0),
                    Err(ProtoError::BadFlag(flag)),
                    "byte {at}"
                );
            }
        }
    }

    #[test]
    fn fd_passes_over_a_socketpair() {
        let (a, b) = pair();
        // SAFETY: the name is a NUL-terminated literal.
        let raw = unsafe { libc::memfd_create(c"proto-test".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(raw >= 0);
        // SAFETY: `raw` was just created.
        let mut mem = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(raw) });
        mem.write_all(b"abc").unwrap();
        let msg = ToWorker::Scan {
            id: 1,
            size: 3,
            deadline_ms: 1000,
        }
        .encode();
        send(a.as_fd(), &msg, &[mem.as_fd()]).unwrap();
        let mut buf = [0u8; MAX_FRAME];
        let (n, mut fds) = recv(b.as_fd(), &mut buf).unwrap();
        assert_eq!(&buf[..n], &msg[..]);
        assert_eq!(fds.len(), 1);
        let mut got = std::fs::File::from(fds.remove(0));
        // The description is shared, so rewind before reading.
        got.seek(SeekFrom::Start(0)).unwrap();
        let mut text = String::new();
        got.read_to_string(&mut text).unwrap();
        assert_eq!(text, "abc");
        // The received fd is close-on-exec.
        // SAFETY: F_GETFD on an fd this test owns.
        let flags = unsafe { libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(&got), libc::F_GETFD) };
        assert_ne!(flags & libc::FD_CLOEXEC, 0);

        // A datagram longer than the buffer is an error, not a short read.
        send(a.as_fd(), &[0u8; 100], &[]).unwrap();
        let mut small = [0u8; 10];
        assert!(recv(b.as_fd(), &mut small).is_err());

        // A closed peer reads as zero bytes.
        drop(a);
        assert_eq!(recv(b.as_fd(), &mut buf).unwrap().0, 0);
    }

    #[test]
    fn string_fields_are_length_capped() {
        let long = "é".repeat(1000);
        let m = FromWorker::Fatal {
            reason: long.clone(),
        };
        let FromWorker::Fatal { reason } = decode_from_worker(&m.encode(), 0).unwrap() else {
            panic!("not a Fatal");
        };
        assert!(reason.len() <= MAX_REASON, "{}", reason.len());
        assert!(long.starts_with(&reason), "cut on a character boundary");

        let m = FromWorker::Ready {
            landlock_abi: 4,
            seccomp: true,
            uid: 0,
            total: 1,
            rules: vec![RuleMeta {
                identifier: long.clone(),
                namespace: long.clone(),
                author: Some(long.clone()),
                license: Some(long.clone()),
            }],
        };
        let FromWorker::Ready { rules, .. } = decode_from_worker(&m.encode(), 0).unwrap() else {
            panic!("not a Ready");
        };
        let r = &rules[0];
        for s in [
            &r.identifier,
            &r.namespace,
            r.author.as_ref().unwrap(),
            r.license.as_ref().unwrap(),
        ] {
            assert!(s.len() <= MAX_STRING, "{}", s.len());
        }

        // A frame whose length prefix claims more than the cap is refused.
        let mut raw = vec![3u8];
        raw.extend_from_slice(&(MAX_REASON as u16 + 1).to_le_bytes());
        raw.extend_from_slice(&vec![b'a'; MAX_REASON + 1]);
        assert_eq!(decode_from_worker(&raw, 0), Err(ProtoError::TooLong));

        // More rule files than one frame may carry.
        let names: Vec<String> = (0..=MAX_FDS).map(|i| format!("s{i}")).collect();
        let raw = ToWorker::Rules { names }.encode();
        assert_eq!(ToWorker::decode(&raw), Err(ProtoError::TooMany));
    }
}
