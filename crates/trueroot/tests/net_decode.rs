//! W4: decoding the two network record kinds. Their headers carry no start
//! time (a cgroup program cannot read one), so the zero-start rule that
//! protects `EntityId` is lifted for them and only for them.

use trueroot::decode::{
    DecodeCounters, DecodeError, RawEvent, Record, decode, decode_record, decode_record_counted,
};
use trueroot_common::net::{RawDnsLearn, RawNetConn};
use trueroot_common::{
    EventHeader, KIND_DNS_LEARN, KIND_EXEC, KIND_NET_CONN, RAW_VERSION, RawExec,
};

fn zeroed<T: Copy>() -> T {
    // SAFETY: only instantiated with padding-free `repr(C)` PODs.
    unsafe { std::mem::zeroed() }
}

fn bytes_of<T: Copy>(v: &T) -> Vec<u8> {
    // SAFETY: padding-free POD, so all size_of bytes are initialised.
    unsafe { std::slice::from_raw_parts(std::ptr::from_ref(v).cast::<u8>(), size_of::<T>()) }
        .to_vec()
}

fn fix(hdr: &mut EventHeader, kind: u16, len: usize) {
    hdr.kind = kind;
    hdr.version = RAW_VERSION;
    hdr.len = u32::try_from(len).unwrap();
    hdr.start_ns = 0;
}

fn net_conn() -> RawNetConn {
    let mut n: RawNetConn = zeroed();
    fix(&mut n.hdr, KIND_NET_CONN, size_of::<RawNetConn>());
    n.hdr.tgid = 4242;
    n.dport = 443;
    n.count = 17;
    n
}

#[test]
fn net_conn_with_zero_start_decodes() {
    let n = net_conn();
    assert_eq!(decode(&bytes_of(&n)), Ok(RawEvent::NetConn(n)));
    assert_eq!(
        decode_record(&bytes_of(&n)),
        Ok(Record::Event(RawEvent::NetConn(n)))
    );
}

#[test]
fn dns_learn_with_zero_start_decodes() {
    let mut d: RawDnsLearn = zeroed();
    fix(&mut d.hdr, KIND_DNS_LEARN, size_of::<RawDnsLearn>());
    d.name_len = 3;
    d.name[..3].copy_from_slice(b"\x01a\x00");
    assert_eq!(decode_record(&bytes_of(&d)), Ok(Record::DnsLearn(d)));
    // Not an ECS event: `decode` refuses it by kind, as it does a fork.
    assert_eq!(
        decode(&bytes_of(&d)),
        Err(DecodeError::UnknownKind(KIND_DNS_LEARN))
    );
}

#[test]
fn exec_with_zero_start_is_still_rejected() {
    let mut e: RawExec = zeroed();
    fix(&mut e.hdr, KIND_EXEC, size_of::<RawExec>());
    assert_eq!(decode(&bytes_of(&e)), Err(DecodeError::ZeroStart));
}

#[test]
fn net_conn_truncated_is_counted() {
    let c = DecodeCounters::default();
    let full = bytes_of(&net_conn());
    assert!(decode_record_counted(&full[..full.len() - 1], &c).is_none());
    // A header that claims less than the struct.
    let mut short = net_conn();
    short.hdr.len -= 8;
    assert!(decode_record_counted(&bytes_of(&short), &c).is_none());
    let mut d: RawDnsLearn = zeroed();
    fix(&mut d.hdr, KIND_DNS_LEARN, size_of::<RawDnsLearn>());
    let full = bytes_of(&d);
    assert!(decode_record_counted(&full[..100], &c).is_none());
    let s = c.snapshot();
    assert_eq!((s.truncated, s.zero_start, s.unknown_kind), (3, 0, 0));
}
