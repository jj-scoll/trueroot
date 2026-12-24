//! W4 (network): layouts, counter indices and the keyed name hash.
//!
//! Kept apart from `layout.rs` so the Phase 2 workstreams do not all append
//! to one file.

use core::mem::{align_of, size_of};
use trueroot_common::net::{
    DnsHashKey, DnsKey, DnsSockVal, DnsVal, EgressCidr, EgressRule, EgressSet, FlowKey, FlowVal,
    NetCtl, RawDnsLearn, RawNetConn, Sip13, dns_name_hash, dotted_to_wire, net_stat, v4_mapped,
};

#[test]
fn net_layouts_are_pinned() {
    assert_eq!(size_of::<FlowKey>(), 24);
    assert_eq!(size_of::<FlowVal>(), 32);
    assert_eq!(size_of::<DnsKey>(), 24);
    assert_eq!(size_of::<DnsVal>(), 32);
    assert_eq!(size_of::<DnsSockVal>(), 32);
    assert_eq!(size_of::<DnsHashKey>(), 16);
    assert_eq!(size_of::<NetCtl>(), 8);
    assert_eq!(size_of::<EgressCidr>(), 32);
    assert_eq!(size_of::<EgressRule>(), 16);
    assert_eq!(size_of::<EgressSet>(), 280);
    // Web-runtime slice 4: 16 bytes more each, the header's `web_session`.
    assert_eq!(size_of::<RawNetConn>(), 176);
    assert_eq!(align_of::<RawNetConn>(), 8);
    assert_eq!(size_of::<RawDnsLearn>(), 400);
}

/// #42: `connects` took the former `_pad` of both records, so the pinned
/// `NET_FLOWS` value and the ring record keep their size and layout. (The
/// record's offsets moved by 16 with the header in web-runtime slice 4.)
#[test]
fn connects_reuse_the_former_pad() {
    use core::mem::offset_of;
    assert_eq!(offset_of!(FlowVal, tags), 24);
    assert_eq!(offset_of!(FlowVal, connects), 28);
    assert_eq!(offset_of!(RawNetConn, count), 168);
    assert_eq!(offset_of!(RawNetConn, connects), 172);
}

#[test]
fn net_stat_indices_are_pinned() {
    assert_eq!(net_stat::LEN, 19);
    assert_eq!(net_stat::RING_FULL, 0);
    assert_eq!(net_stat::DNS_SEEN, 15);
    assert_eq!(net_stat::UDP_CONNECT_UNSPEC, 16);
    assert_eq!(net_stat::UDP_SEND_UNSPEC, 17);
    assert_eq!(net_stat::WOULD_DENY_LOST, 18);
}

#[test]
fn v4_mapped_is_the_rfc_4291_form() {
    let m = v4_mapped([127, 0, 0, 1]);
    assert_eq!(&m[..10], &[0u8; 10]);
    assert_eq!(&m[10..], &[0xff, 0xff, 127, 0, 0, 1]);
}

/// SipHash-1-3 over raw bytes through the public block interface, the way
/// `dns_name_hash` drives it but without lower-casing.
fn sip13_raw(key: &DnsHashKey, bytes: &[u8]) -> u64 {
    let mut s = Sip13::new(key);
    let (blocks, rest) = bytes.as_chunks::<8>();
    for c in blocks {
        s.block(u64::from_le_bytes(*c));
    }
    let mut tail = (bytes.len() as u64 & 0xff) << 56;
    for (i, b) in rest.iter().enumerate() {
        tail |= u64::from(*b) << (8 * i);
    }
    s.finish(tail)
}

#[test]
fn sip13_matches_reference_vectors() {
    use core::hash::Hasher;
    let key = DnsHashKey {
        k0: 0x0706050403020100,
        k1: 0x0f0e0d0c0b0a0908,
    };
    let bytes: Vec<u8> = (0..=254u8).collect();
    for n in [0usize, 1, 7, 8, 15, 255] {
        let mut reference = siphasher::sip::SipHasher13::new_with_keys(key.k0, key.k1);
        reference.write(&bytes[..n]);
        assert_eq!(
            sip13_raw(&key, &bytes[..n]),
            reference.finish(),
            "{n} bytes"
        );
    }
}

#[test]
fn dns_name_hash_ignores_case() {
    let k = DnsHashKey { k0: 7, k1: 9 };
    let lower = dns_name_hash(&k, b"\x04pypi\x03org");
    assert_eq!(dns_name_hash(&k, b"\x04PyPI\x03Org"), lower);
    assert_ne!(dns_name_hash(&k, b"\x04pypj\x03org"), lower);
    // Lower-casing is the only difference from the raw hash.
    assert_eq!(lower, sip13_raw(&k, b"\x04pypi\x03org"));
}

/// The kernel parser's walk: all 32 words of a zero-padded 256-byte
/// buffer, a mask deciding whether each is hashed (`dns.rs::hash_name`).
#[test]
fn masked_fixed_length_hash_matches_dns_name_hash() {
    let key = DnsHashKey {
        k0: 0x1122_3344_5566_7788,
        k1: 0x99aa_bbcc_ddee_ff00,
    };
    let bytes: Vec<u8> = (0..254u32).map(|i| b'a' + (i % 26) as u8).collect();
    for l in [0usize, 1, 7, 8, 9, 16, 63, 64, 247, 248, 253, 254] {
        let mut buf = [0u8; 256];
        buf[..l].copy_from_slice(&bytes[..l]);
        let blocks = (l / 8) as u64;
        let mut s = Sip13::new(&key);
        let mut tail = 0u64;
        for (w, c) in buf.as_chunks::<8>().0.iter().enumerate() {
            let word = u64::from_le_bytes(*c);
            let whole = if (w as u64) < blocks { u64::MAX } else { 0 };
            s.block_if(word, whole);
            tail |= word & !whole;
        }
        let got = s.finish(tail | ((l as u64) << 56));
        assert_eq!(got, dns_name_hash(&key, &bytes[..l]), "length {l}");
    }
}

#[test]
fn dotted_to_wire_cases() {
    let wire = |n: &str| dotted_to_wire(n).map(|(b, len)| b[..len].to_vec());
    assert_eq!(wire("PyPI.org"), Some(b"\x04PyPI\x03org".to_vec()));
    assert_eq!(wire("a"), Some(b"\x01a".to_vec()));
    let label64 = format!("{}.test", "a".repeat(64));
    let name256 = vec![
        "a".repeat(63),
        "a".repeat(63),
        "a".repeat(63),
        "a".repeat(62),
        "a".into(),
    ]
    .join(".");
    assert_eq!(name256.len(), 256);
    for bad in ["", "a..b", ".a", label64.as_str(), name256.as_str()] {
        assert_eq!(wire(bad), None, "{bad:?}");
    }
}
