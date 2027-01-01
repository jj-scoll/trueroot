//! Raw ring-buffer record decoding.
//!
//! **Trust boundary.** The bytes come from the kernel ring buffer, written by
//! our own BPF programs but read here as untrusted: a verifier bug, a layout
//! mismatch between the object and this binary, or a stale pinned map must
//! not be able to panic or corrupt the daemon. Policy:
//!
//! - A buffer shorter than the record it claims to be, a header whose `len`
//!   is smaller than the record struct or larger than the buffer, and a
//!   buffer too short for a header are all [`DecodeError::Truncated`].
//! - An unknown `kind` is [`DecodeError::UnknownKind`]; a `version` that is
//!   neither [`RAW_VERSION`] nor one of [`OLDER`] is
//!   [`DecodeError::Version`]. Both are dropped, not guessed at, because the
//!   layout is unknown.
//! - A buffer longer than the record is accepted (ring-buffer records are
//!   8-byte aligned, so trailing padding is normal); the extra bytes are
//!   ignored.
//! - A record whose `hdr.start_ns` is 0 is [`DecodeError::ZeroStart`]:
//!   `EntityId` is `(boot_id, tgid, start_ns)`, so a zero start time would
//!   merge unrelated processes (Task 9 context item 7).
//!   The two network kinds (W4) are exempt: their header has no start time
//!   and no `EntityId` is built from it.
//! - Every failure is counted in [`DecodeCounters`] (see [`decode_counted`])
//!   and the record is dropped. Nothing here panics on any input.

use std::sync::atomic::{AtomicU64, Ordering};

use trueroot_common::{
    AUDIT_UNSET, EventHeader, KIND_AV_HIT, KIND_EXEC, KIND_EXIT, KIND_FILE_CHANGE, KIND_FORK,
    KIND_LAUNCH_GUARD, KIND_POLICY_MATCH, KIND_SELF_PROTECTION, RAW_VERSION, RawAvHit, RawExec,
    RawExecTags, RawExit, RawFileChange, RawFork, RawLaunchGuard, RawPolicyMatch,
    RawSelfProtection, fim_op,
};
use trueroot_common::{
    KIND_DNS_LEARN, KIND_NET_CONN,
    net::{RawDnsLearn, RawNetConn},
};

/// One decoded kernel record.
// Short-lived (decode, then consumed by `observe`); boxing would add an
// allocation per event for no benefit.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawEvent {
    Exec(RawExec),
    Exit(RawExit),
    PolicyMatch(RawPolicyMatch),
    LaunchGuard(RawLaunchGuard),
    SelfProtection(RawSelfProtection),
    /// W2: an access to a file in the antivirus deny table.
    AvHit(RawAvHit),
    /// W3: not an event by itself; the file-integrity worker settles and
    /// judges it.
    FileChange(RawFileChange),
    /// W4: a connect, an unconnected send, or a drained flow row.
    NetConn(RawNetConn),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    #[error("truncated record")]
    Truncated,
    #[error("unknown record kind {0}")]
    UnknownKind(u16),
    #[error("unsupported record version {0}")]
    Version(u16),
    #[error("record without a start time")]
    ZeroStart,
}

/// Bytes of `EventHeader` that `decode` reads before knowing the kind:
/// `kind: u16`, `version: u16`, `len: u32`.
const PREFIX: usize = 8;

/// The versions before [`RAW_VERSION`] that still decode: a program from
/// before a bump may still be attached across an upgrade. 3 is 4 without a
/// ring sequence (see [`seq_of`]); 4 is 5 with a shorter exec record (see
/// [`read_exec`]).
pub const OLDER: [u16; 2] = [3, 4];

fn readable(version: u16) -> bool {
    version == RAW_VERSION || OLDER.contains(&version)
}

/// The bytes of `t`, as they are in a ring buffer.
pub(crate) fn bytes_of<T: aya::Pod>(t: &T) -> &[u8] {
    // SAFETY: `T: Pod` has no padding, so each of its bytes is initialised.
    unsafe { std::slice::from_raw_parts(std::ptr::from_ref(t).cast(), size_of::<T>()) }
}

/// The reverse of [`bytes_of`].
pub(crate) fn from_bytes<T: aya::Pod>(buf: &[u8]) -> Option<T> {
    read(buf, size_of::<T>() as u32).ok()
}

/// Reads one `T` from the front of `buf`.
///
/// `buf` may be unaligned (a ring-buffer slice), so this copies bytes with
/// `read_unaligned`. `buf.len() >= size_of::<T>()` is checked first.
fn read<T: aya::Pod>(buf: &[u8], hdr_len: u32) -> Result<T, DecodeError> {
    let need = size_of::<T>();
    if buf.len() < need || (hdr_len as usize) < need || hdr_len as usize > buf.len() {
        return Err(DecodeError::Truncated);
    }
    // SAFETY: `buf` has at least `size_of::<T>()` readable bytes, and `T:
    // Pod` means every bit pattern is a valid `T`.
    Ok(unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<T>()) })
}

/// An exec record of `version`. Before 5 it ended at `args`: the login
/// reads as unset, whatever follows it in the ring buffer.
fn read_exec(buf: &[u8], hdr_len: u32, version: u16) -> Result<RawExec, DecodeError> {
    const OLD: usize = std::mem::offset_of!(RawExec, loginuid);
    if version == RAW_VERSION {
        return read(buf, hdr_len);
    }
    if buf.len() < OLD || (hdr_len as usize) < OLD || hdr_len as usize > buf.len() {
        return Err(DecodeError::Truncated);
    }
    let mut full = [0u8; size_of::<RawExec>()];
    full[..OLD].copy_from_slice(&buf[..OLD]);
    let mut e: RawExec = read(&full, full.len() as u32)?;
    e.loginuid = AUDIT_UNSET;
    e.sessionid = AUDIT_UNSET;
    Ok(e)
}

/// A policy match. Before `dirs` it ended at `path`, in every version so
/// far: its length says which it is. The older one reads as no directory,
/// whatever follows it in the ring buffer.
fn read_policy_match(buf: &[u8], hdr_len: u32) -> Result<RawPolicyMatch, DecodeError> {
    const OLD: usize = std::mem::offset_of!(RawPolicyMatch, dirs);
    if hdr_len as usize != OLD || buf.len() < OLD {
        return read(buf, hdr_len);
    }
    let mut full = [0u8; size_of::<RawPolicyMatch>()];
    full[..OLD].copy_from_slice(&buf[..OLD]);
    let mut m: RawPolicyMatch = read(&full, full.len() as u32)?;
    m.dir_info = 0;
    Ok(m)
}

/// Decodes one record that becomes an ECS event. A fork record is not one
/// and is [`DecodeError::UnknownKind`] here; [`decode_record`] decodes
/// every kind. Never panics; see the module docs for the policy.
pub fn decode(buf: &[u8]) -> Result<RawEvent, DecodeError> {
    if buf.len() < PREFIX {
        return Err(DecodeError::Truncated);
    }
    let kind = u16::from_ne_bytes([buf[0], buf[1]]);
    let version = u16::from_ne_bytes([buf[2], buf[3]]);
    let len = u32::from_ne_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if !matches!(
        kind,
        KIND_EXEC
            | KIND_EXIT
            | KIND_POLICY_MATCH
            | KIND_LAUNCH_GUARD
            | KIND_SELF_PROTECTION
            | KIND_AV_HIT
            | KIND_FILE_CHANGE
            | KIND_NET_CONN
    ) {
        return Err(DecodeError::UnknownKind(kind));
    }
    if !readable(version) {
        return Err(DecodeError::Version(version));
    }
    let ev = match kind {
        KIND_EXEC => RawEvent::Exec(read_exec(buf, len, version)?),
        KIND_EXIT => RawEvent::Exit(read(buf, len)?),
        KIND_LAUNCH_GUARD => RawEvent::LaunchGuard(read(buf, len)?),
        KIND_SELF_PROTECTION => RawEvent::SelfProtection(read(buf, len)?),
        KIND_AV_HIT => RawEvent::AvHit(read(buf, len)?),
        // One layout only: a record of another length is not this struct.
        KIND_FILE_CHANGE if len as usize != size_of::<RawFileChange>() => {
            return Err(DecodeError::Truncated);
        }
        KIND_FILE_CHANGE => RawEvent::FileChange(read(buf, len)?),
        KIND_NET_CONN => RawEvent::NetConn(read(buf, len)?),
        _ => RawEvent::PolicyMatch(read_policy_match(buf, len)?),
    };
    let start_ns = match &ev {
        RawEvent::Exec(e) => e.hdr.start_ns,
        RawEvent::Exit(e) => e.hdr.start_ns,
        RawEvent::PolicyMatch(e) => e.hdr.start_ns,
        RawEvent::LaunchGuard(e) => e.hdr.start_ns,
        RawEvent::SelfProtection(e) => e.hdr.start_ns,
        RawEvent::AvHit(e) => e.hdr.start_ns,
        // A close or a mount can run in a task with no identity; the
        // worker does not take a writer from it.
        RawEvent::FileChange(e) if matches!(e.op, fim_op::CLOSE_WRITE | fim_op::MOUNT) => 1,
        RawEvent::FileChange(e) => e.hdr.start_ns,
        // A cgroup program cannot read a start time; the entity is found
        // by pid in userspace, never built from this header.
        RawEvent::NetConn(_) => return Ok(ev),
    };
    if start_ns == 0 {
        return Err(DecodeError::ZeroStart);
    }
    Ok(ev)
}

/// Per-reason counts of dropped records.
#[derive(Debug, Default)]
pub struct DecodeCounters {
    truncated: AtomicU64,
    unknown_kind: AtomicU64,
    version: AtomicU64,
    zero_start: AtomicU64,
}

/// A point-in-time copy of [`DecodeCounters`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DecodeStats {
    pub truncated: u64,
    pub unknown_kind: u64,
    pub version: u64,
    pub zero_start: u64,
}

impl DecodeCounters {
    pub fn record(&self, e: &DecodeError) {
        let c = match e {
            DecodeError::Truncated => &self.truncated,
            DecodeError::UnknownKind(_) => &self.unknown_kind,
            DecodeError::Version(_) => &self.version,
            DecodeError::ZeroStart => &self.zero_start,
        };
        c.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> DecodeStats {
        DecodeStats {
            truncated: self.truncated.load(Ordering::Relaxed),
            unknown_kind: self.unknown_kind.load(Ordering::Relaxed),
            version: self.version.load(Ordering::Relaxed),
            zero_start: self.zero_start.load(Ordering::Relaxed),
        }
    }
}

/// Any decoded kernel record: one that becomes an ECS event, or a fork.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    Event(RawEvent),
    Fork(RawFork),
    /// What an exec gave its process. Like a fork, it only updates userspace
    /// state.
    ExecTags(RawExecTags),
    /// W4: an address the kernel learned for a name. Like a fork, it only
    /// updates userspace state.
    DnsLearn(RawDnsLearn),
}

/// Decodes one record of any kind, a fork included. Never panics; the
/// policy is [`decode`]'s (see the module docs).
pub fn decode_record(buf: &[u8]) -> Result<Record, DecodeError> {
    if buf.len() >= PREFIX && u16::from_ne_bytes([buf[0], buf[1]]) == KIND_FORK {
        let version = u16::from_ne_bytes([buf[2], buf[3]]);
        if !readable(version) {
            return Err(DecodeError::Version(version));
        }
        let len = u32::from_ne_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let f: RawFork = read(buf, len)?;
        if f.hdr.start_ns == 0 {
            return Err(DecodeError::ZeroStart);
        }
        if len as usize > size_of::<RawFork>() {
            return Ok(Record::ExecTags(read(buf, len)?));
        }
        return Ok(Record::Fork(f));
    }
    if buf.len() >= PREFIX && u16::from_ne_bytes([buf[0], buf[1]]) == KIND_DNS_LEARN {
        let version = u16::from_ne_bytes([buf[2], buf[3]]);
        if !readable(version) {
            return Err(DecodeError::Version(version));
        }
        let len = u32::from_ne_bytes([buf[4], buf[5], buf[6], buf[7]]);
        // No start time, as for a net record (see `decode`).
        return Ok(Record::DnsLearn(read(buf, len)?));
    }
    decode(buf).map(Record::Event)
}

/// The ring sequence ([`trueroot_common::seq`]) of a record straight from
/// the ring buffer: `None` for a buffer too short to hold it, a record of
/// a version without one (3), and a DNS answer, which the kernel does not stamp (`dns.rs`). Never panics.
pub fn seq_of(buf: &[u8]) -> Option<u32> {
    const AT: usize = std::mem::offset_of!(EventHeader, seq);
    let word = buf.get(AT..AT + 4)?;
    let kind = u16::from_ne_bytes([buf[0], buf[1]]);
    let version = u16::from_ne_bytes([buf[2], buf[3]]);
    (matches!(version, 4 | RAW_VERSION) && kind != KIND_DNS_LEARN)
        .then(|| u32::from_ne_bytes([word[0], word[1], word[2], word[3]]))
}

/// [`decode_record`], counting a failure in `counters`.
pub fn decode_record_counted(buf: &[u8], counters: &DecodeCounters) -> Option<Record> {
    match decode_record(buf) {
        Ok(r) => Some(r),
        Err(e) => {
            counters.record(&e);
            None
        }
    }
}

/// [`decode`], counting a failure in `counters` and returning `None`.
pub fn decode_counted(buf: &[u8], counters: &DecodeCounters) -> Option<RawEvent> {
    match decode(buf) {
        Ok(ev) => Some(ev),
        Err(e) => {
            counters.record(&e);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use trueroot_common::{KIND_FILE_CHANGE, RawFileChange, fim_op};

    fn file_change(op: u8, start_ns: u64) -> Vec<u8> {
        // SAFETY: `RawFileChange` is plain old data; all-zero is valid.
        let mut r: RawFileChange = unsafe { std::mem::zeroed() };
        r.hdr.kind = KIND_FILE_CHANGE;
        r.hdr.version = RAW_VERSION;
        r.hdr.len = size_of::<RawFileChange>() as u32;
        r.hdr.start_ns = start_ns;
        r.op = op;
        r.name[..4].copy_from_slice(b"sudo");
        // SAFETY: reading the bytes of a padding-free `repr(C)` value.
        unsafe {
            std::slice::from_raw_parts((&raw const r).cast::<u8>(), size_of::<RawFileChange>())
        }
        .to_vec()
    }

    #[test]
    fn file_change_decodes() {
        assert_eq!(size_of::<RawFileChange>(), 728);
        let b = file_change(fim_op::CREATE, 7);
        let Ok(RawEvent::FileChange(r)) = decode(&b) else {
            panic!("{:?}", decode(&b));
        };
        assert_eq!(r.op, fim_op::CREATE);
        assert_eq!(&r.name[..5], b"sudo\0");
    }

    #[test]
    fn file_change_wrong_length_is_rejected() {
        let b = file_change(fim_op::CREATE, 7);
        assert_eq!(decode(&b[..727]), Err(DecodeError::Truncated));
        // A header that claims another length is another layout.
        for len in [727u32, 736] {
            let mut longer = b.clone();
            longer.resize(736, 0);
            longer[4..8].copy_from_slice(&len.to_ne_bytes());
            assert_eq!(decode(&longer), Err(DecodeError::Truncated), "{len}");
        }
        // Trailing ring-buffer padding is fine.
        let mut padded = b.clone();
        padded.resize(736, 0);
        assert!(decode(&padded).is_ok());
    }

    #[test]
    fn close_write_with_zero_start_decodes() {
        for op in [fim_op::CLOSE_WRITE, fim_op::MOUNT] {
            assert!(matches!(
                decode(&file_change(op, 0)),
                Ok(RawEvent::FileChange(_))
            ));
        }
    }

    /// EDR item 4: every current record carries its ring sequence but a
    /// DNS answer (`bpf_ringbuf_output`, which cannot stamp only on
    /// success); a buffer too short for the word carries none.
    #[test]
    fn seq_is_read_from_current_records_but_dns_answers() {
        let mut b = file_change(fim_op::CREATE, 7);
        let at = core::mem::offset_of!(trueroot_common::EventHeader, seq);
        b[at..at + 4].copy_from_slice(&0x00c0_0005u32.to_ne_bytes());
        assert_eq!(seq_of(&b), Some(0x00c0_0005));
        assert_eq!(seq_of(&b[..at + 3]), None);
        let mut dns = b.clone();
        dns[0..2].copy_from_slice(&trueroot_common::KIND_DNS_LEARN.to_ne_bytes());
        assert_eq!(seq_of(&dns), None);
        let mut old = b;
        old[2..4].copy_from_slice(&3u16.to_ne_bytes());
        assert_eq!(seq_of(&old), None);
    }

    #[test]
    fn open_write_with_zero_start_is_rejected() {
        assert_eq!(
            decode(&file_change(fim_op::OPEN_WRITE, 0)),
            Err(DecodeError::ZeroStart)
        );
    }
}
