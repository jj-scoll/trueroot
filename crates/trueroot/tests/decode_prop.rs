//! Property tests for the ring-buffer decoder (Task 9 context item 9, a
//! hard gate): every `Raw*` kind round-trips, arbitrary bytes never panic,
//! and a record without a start time is dropped (context item 7).

use proptest::prelude::*;
use trueroot::decode::{
    DecodeCounters, DecodeError, RawEvent, Record, decode, decode_counted, decode_record,
    decode_record_counted,
};
use trueroot_common::{
    EventHeader, KIND_EXEC, KIND_EXIT, KIND_FORK, KIND_POLICY_MATCH, RAW_VERSION, RawExec, RawExit,
    RawFork, RawPolicyMatch,
};

/// Reads a `T` from arbitrary bytes. Only instantiated with the `Raw*`
/// types, which are padding-free `repr(C)` PODs: every bit pattern is valid.
fn from_bytes<T: Copy>(b: &[u8]) -> T {
    assert!(b.len() >= size_of::<T>());
    // SAFETY: length checked above; see the doc comment for validity.
    unsafe { std::ptr::read_unaligned(b.as_ptr().cast::<T>()) }
}

fn bytes_of<T: Copy>(v: &T) -> Vec<u8> {
    // SAFETY: padding-free POD, so all size_of bytes are initialised.
    unsafe { std::slice::from_raw_parts(std::ptr::from_ref(v).cast::<u8>(), size_of::<T>()) }
        .to_vec()
}

/// Makes `hdr` a valid header for a `T` record of `kind` with `start_ns`.
fn fix(hdr: &mut EventHeader, kind: u16, len: usize, start_ns: u64) {
    hdr.kind = kind;
    hdr.version = RAW_VERSION;
    hdr.len = u32::try_from(len).unwrap();
    hdr.start_ns = start_ns;
}

fn exec_from(bytes: &[u8], start_ns: u64) -> RawExec {
    let mut e: RawExec = from_bytes(bytes);
    fix(&mut e.hdr, KIND_EXEC, size_of::<RawExec>(), start_ns);
    e
}

fn exit_from(bytes: &[u8], start_ns: u64) -> RawExit {
    let mut e: RawExit = from_bytes(bytes);
    fix(&mut e.hdr, KIND_EXIT, size_of::<RawExit>(), start_ns);
    e
}

fn policy_from(bytes: &[u8], start_ns: u64) -> RawPolicyMatch {
    let mut e: RawPolicyMatch = from_bytes(bytes);
    fix(
        &mut e.hdr,
        KIND_POLICY_MATCH,
        size_of::<RawPolicyMatch>(),
        start_ns,
    );
    e
}

fn fork_from(bytes: &[u8], start_ns: u64) -> RawFork {
    let mut e: RawFork = from_bytes(bytes);
    fix(&mut e.hdr, KIND_FORK, size_of::<RawFork>(), start_ns);
    e
}

fn with_pad(mut b: Vec<u8>, pad: usize) -> Vec<u8> {
    b.resize(b.len() + pad, 0xA5);
    b
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn exec_roundtrips(
        bytes in prop::collection::vec(any::<u8>(), size_of::<RawExec>()),
        start in 1u64..,
        pad in 0usize..16,
    ) {
        let e = exec_from(&bytes, start);
        prop_assert_eq!(decode(&with_pad(bytes_of(&e), pad)), Ok(RawEvent::Exec(e)));
    }

    #[test]
    fn exit_roundtrips(
        bytes in prop::collection::vec(any::<u8>(), size_of::<RawExit>()),
        start in 1u64..,
        pad in 0usize..16,
    ) {
        let e = exit_from(&bytes, start);
        prop_assert_eq!(decode(&with_pad(bytes_of(&e), pad)), Ok(RawEvent::Exit(e)));
    }

    #[test]
    fn policy_match_roundtrips(
        bytes in prop::collection::vec(any::<u8>(), size_of::<RawPolicyMatch>()),
        start in 1u64..,
        pad in 0usize..16,
    ) {
        let e = policy_from(&bytes, start);
        prop_assert_eq!(
            decode(&with_pad(bytes_of(&e), pad)),
            Ok(RawEvent::PolicyMatch(e))
        );
    }

    /// A fork record round-trips through `decode_record`; `decode`, which
    /// yields only records that become ECS events, refuses it by kind.
    #[test]
    fn fork_roundtrips(
        bytes in prop::collection::vec(any::<u8>(), size_of::<RawFork>()),
        start in 1u64..,
        pad in 0usize..16,
    ) {
        let e = fork_from(&bytes, start);
        let b = with_pad(bytes_of(&e), pad);
        prop_assert_eq!(decode_record(&b), Ok(Record::Fork(e)));
        prop_assert_eq!(decode(&b), Err(DecodeError::UnknownKind(KIND_FORK)));
    }

    /// Every event kind decodes the same through `decode_record`.
    #[test]
    fn event_records_match_decode(
        bytes in prop::collection::vec(any::<u8>(), size_of::<RawExec>()),
        start in 1u64..,
    ) {
        let b = bytes_of(&exec_from(&bytes, start));
        prop_assert_eq!(decode_record(&b), decode(&b).map(Record::Event));
        let b = bytes_of(&exit_from(&bytes[..size_of::<RawExit>()], start));
        prop_assert_eq!(decode_record(&b), decode(&b).map(Record::Event));
    }

    /// Any prefix shorter than the record is truncation, never a panic.
    #[test]
    fn truncated_records_are_errors(
        bytes in prop::collection::vec(any::<u8>(), size_of::<RawExec>()),
        cut in 0usize..size_of::<RawExec>(),
    ) {
        let full = bytes_of(&exec_from(&bytes, 1));
        prop_assert_eq!(decode(&full[..cut]), Err(DecodeError::Truncated));
    }

    /// Context item 7: `start_ns == 0` would collide entity ids, so every
    /// kind with a zero start time is dropped and counted.
    #[test]
    fn zero_start_is_dropped_and_counted(
        exec in prop::collection::vec(any::<u8>(), size_of::<RawExec>()),
        exit in prop::collection::vec(any::<u8>(), size_of::<RawExit>()),
        pm in prop::collection::vec(any::<u8>(), size_of::<RawPolicyMatch>()),
    ) {
        let c = DecodeCounters::default();
        for b in [
            bytes_of(&exec_from(&exec, 0)),
            bytes_of(&exit_from(&exit, 0)),
            bytes_of(&policy_from(&pm, 0)),
        ] {
            prop_assert_eq!(decode(&b), Err(DecodeError::ZeroStart));
            prop_assert!(decode_counted(&b, &c).is_none());
        }
        let f = bytes_of(&fork_from(&exit[..size_of::<RawFork>()], 0));
        prop_assert_eq!(decode_record(&f), Err(DecodeError::ZeroStart));
        prop_assert!(decode_record_counted(&f, &c).is_none());
        prop_assert_eq!(c.snapshot().zero_start, 4);
    }

    /// A fork prefix shorter than the record is truncation.
    #[test]
    fn truncated_forks_are_errors(
        bytes in prop::collection::vec(any::<u8>(), size_of::<RawFork>()),
        cut in 0usize..size_of::<RawFork>(),
    ) {
        let full = bytes_of(&fork_from(&bytes, 1));
        prop_assert_eq!(decode_record(&full[..cut]), Err(DecodeError::Truncated));
    }

    /// Arbitrary bytes, including ones with a valid kind and version
    /// prefix, never panic.
    #[test]
    fn arbitrary_bytes_never_panic(
        mut bytes in prop::collection::vec(any::<u8>(), 0..2048),
        kind in prop_oneof![
            Just(KIND_EXEC),
            Just(KIND_EXIT),
            Just(KIND_POLICY_MATCH),
            Just(KIND_FORK),
            any::<u16>(),
        ],
        valid_prefix in any::<bool>(),
    ) {
        if valid_prefix && bytes.len() >= 4 {
            bytes[..2].copy_from_slice(&kind.to_ne_bytes());
            bytes[2..4].copy_from_slice(&RAW_VERSION.to_ne_bytes());
        }
        let c = DecodeCounters::default();
        let _ = decode(&bytes);
        let _ = decode_counted(&bytes, &c);
        let _ = decode_record(&bytes);
        let _ = decode_record_counted(&bytes, &c);
    }
}

/// Phase 2 reserved kinds (rulings 2026-12-01, ruling 2) have no struct
/// yet: a record of one is an unknown kind, counted, never an event and
/// never a panic, whatever its length. W1 gave `KIND_LAUNCH_GUARD` and
/// `KIND_SELF_PROTECTION` their structs, W3 `KIND_FILE_CHANGE` its own
/// and W4 `KIND_NET_CONN` and `KIND_DNS_LEARN` theirs
/// (`tests/net_decode.rs`), so they are no longer in the list.
#[test]
fn reserved_phase2_kinds_are_counted_as_unknown() {
    use trueroot_common::KIND_AV_HIT;
    let reserved = [KIND_AV_HIT];
    let c = DecodeCounters::default();
    let mut n = 0;
    for kind in reserved {
        for len in [8usize, size_of::<RawFork>(), size_of::<RawExec>(), 4096] {
            let mut b = vec![0xa5u8; len];
            b[..2].copy_from_slice(&kind.to_ne_bytes());
            b[2..4].copy_from_slice(&RAW_VERSION.to_ne_bytes());
            b[4..8].copy_from_slice(&u32::try_from(len).unwrap().to_ne_bytes());
            assert_eq!(decode(&b), Err(DecodeError::UnknownKind(kind)));
            assert_eq!(decode_record(&b), Err(DecodeError::UnknownKind(kind)));
            assert_eq!(decode_record_counted(&b, &c), None);
            n += 1;
        }
    }
    let s = c.snapshot();
    assert_eq!(
        (s.unknown_kind, s.truncated, s.version, s.zero_start),
        (n, 0, 0, 0)
    );
}

/// `RAW_VERSION` went 1 -> 2 with the Phase 2 preparatory change: a record
/// from a version-1 program (one still attached across an upgrade) is
/// dropped as a version mismatch, not misread.
#[test]
fn version_1_records_are_a_version_mismatch() {
    let mut e: RawExit = from_bytes(&vec![0u8; size_of::<RawExit>()]);
    fix(&mut e.hdr, KIND_EXIT, size_of::<RawExit>(), 1);
    assert!(decode(&bytes_of(&e)).is_ok());
    e.hdr.version = 1;
    assert_eq!(decode(&bytes_of(&e)), Err(DecodeError::Version(1)));
    let mut f: RawFork = from_bytes(&vec![0u8; size_of::<RawFork>()]);
    fix(&mut f.hdr, KIND_FORK, size_of::<RawFork>(), 1);
    f.hdr.version = 1;
    assert_eq!(decode_record(&bytes_of(&f)), Err(DecodeError::Version(1)));
}
